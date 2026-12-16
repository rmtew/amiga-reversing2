"""Normalized accepted bindings and owned source slots on the one primary root.

Native use slots authorize the codec. Definitions own spelling; reverse routes
are checked projections of cell contributions. No source parser or writer lives
here. Every transient plan belongs to the current operation and canonical owner.
"""
import copy,uuid
from types import MappingProxyType
from bisect import bisect_left
from collections import defaultdict
from . import definition_resources as resources,definition_checkpoint as dc
from amiga_reversing.disasm.behaviour_validation import LoadedSource
LOADED_SOURCE=LoadedSource(__file__)
SEP='\x1f'
SCHEMA='accepted-binding-program-v1'
LABELS='source_globals/labels';DECLS='source_globals/declarations'
DEFINITIONS=(LABELS,DECLS)
NAMING=('seeded_code_labels','absolute_code_labels','seeded_entities')

def bkey(owner,identity):return owner+SEP+'binding'+SEP+identity

def rprefix(owner,identity):return owner+SEP+'consumers'+SEP+identity+SEP

def target_prefix(owner,section,offset):return owner+SEP+'targets'+SEP+f'{section:08x}:{offset:08x}'+SEP

def namespace_prefix(owner,target):return owner+SEP+('source_import' if target[0]=='source-include' else 'namespace')+SEP

def marker(owner):return owner+SEP+'binding_program'
def unknown_prefix(owner):return owner+SEP+'binding_unknown'+SEP

def state(current):
    value=current.access.get(current.tree,marker(current.owner))
    if value is None:return None
    if value.get('coverage')!='owned-sites-v1':raise ValueError('binding contributions require fresh admission')
    unknown=current.store.subtree(current.tree,unknown_prefix(current.owner))
    return {**value,'source_names':'unknown' if value.get('global_names')!='complete' or unknown is not None else 'complete'}

def _frame():
    resources.read(LOADED_SOURCE.path,sha256=LOADED_SOURCE.sha256,category='tool-source')
    frame=resources.current()
    if frame is None:raise ValueError('binding program requires operation ownership')
    if not hasattr(frame,'binding_plans'):frame.binding_plans={};frame.binding_ids={};frame.binding_owners={}
    return frame

def _scope(owner,current):return (str(current.store.root) if current is not None else 'admission',owner)

def definition_target(name,row):
    if name==LABELS:return ['source',row.get('source_section_index',0),row.get('source_offset',0)]
    if row.get('kind')==4:return ['source-include',row['name']]
    if row.get('definition_subject'):return ['authored-declaration',row['definition_subject']]
    if row.get('definition_owner'):return ['program-declaration',row['definition_owner']]
    if row.get('has_source_target'):return ['source',row.get('section_index',0),row.get('offset',0)]
    if row.get('nominal_subject'):return ['nominal',row['nominal_subject'],row.get('nominal_field_plus_one',0)]
    return ['declaration',row.get('kind',0),row.get('logical_address',0)]


def roles(name,row):
    if name==LABELS:
        for index,value in enumerate(row):
            target=definition_target(name,value)
            for field in ('name','storage_name'):
                if value.get(field):yield f'{index}:{field}',value[field],target
    elif name==DECLS and row.get('name'):
        target=definition_target(name,row)
        yield 'name',row['name'],target

def identity(owner,name,key,role,current=None):
    from .definition_append_current import mk
    f=_frame();scope=(*_scope(owner,current),name,key,role)
    if scope not in f.binding_ids:
        metadata=current.access.metadata(current.tree,mk(owner,name,key)) if current is not None else None
        old=(metadata or {}).get('binding_ids',{}).get(role)
        f.binding_ids[scope]=old or uuid.uuid4().hex
    return f.binding_ids[scope]

def definition(owner,name,key,row,current=None):
    result={};ids={}
    for role,spelling,target in roles(name,row):
        ident=identity(owner,name,key,role,current);ids[role]=ident
        selected=_frame().binding_owners.get((*_scope(owner,current),ident),(name,key,role))
        result[bkey(owner,ident)]={'group':selected[0],'key':selected[1],'role':selected[2],'target':target}
        claim={'binding_subject':ident,'target_subject':target}
        result[namespace_prefix(owner,target)+spelling]=claim
        if target[0]=='source':result[target_prefix(owner,*target[1:])+ident]=ident
    return ids,result

def definition_name(row,role):
    if role=='name':return row['name']
    index,field=role.split(':',1);return row[int(index)][field]

def binding(current,ident):
    resources.read(LOADED_SOURCE.path,sha256=LOADED_SOURCE.sha256,category='tool-source')
    from .definition_append_current import rk
    loc=current.access.get(current.tree,bkey(current.owner,ident))
    if loc is None:raise ValueError('missing accepted binding subject')
    value=current.access.get(current.tree,rk(current.owner,loc['group'],loc['key']))
    if value is None or value['header'].get('binding_ids',{}).get(loc['role'])!=ident:
        raise ValueError('binding owner/definition differs')
    return loc,definition_name(value['body'],loc['role'])

def slot(value,kind,row,field,operand):
    """ABI field selectors from the existing native Use record, not discovery."""
    if kind==4:
        obj=value[4]
        if field in (0,1):return obj['encoding_operands' if field==0 else 'display_operands'][operand]['symbol_ref'],'name'
        if field in (3,4):return obj['encoding_operands' if field==3 else 'display_operands'][operand]['symbol_ref'],'symbolic_addend_name'
        if field==2:return obj['symbol_accesses'][operand],'symbol_name'
    elif kind==1:
        if field in (0,1,2):return value[5][row],('expression','target_symbol','base_symbol')[field]
    elif kind==5 and field==0 and operand==0:
        return value[4].get('selected_owner',value[4].get('fragment_context_owner',{})),'label'
    raise ValueError('unsupported accepted binding slot')

def _metadata(value,names,*,encode):
    contribution=value[6].get('identifier_contribution')
    if contribution:
        for use in contribution.get('uses',[]):
            if encode and 'spelling' in use:
                ident=names.get(use.pop('spelling'))
                if ident is None:raise ValueError('native identifier import omitted')
                use['binding_subject']=ident
            elif not encode and 'binding_subject' in use:use['spelling']=names[use.pop('binding_subject')]

def operation_inputs(current):
    frame=_frame()
    if not hasattr(frame,'accepted_binding_inputs'):frame.accepted_binding_inputs={}
    if id(current) not in frame.accepted_binding_inputs:frame.accepted_binding_inputs[id(current)]=AcceptedBindingInputs(current)
    return frame.accepted_binding_inputs[id(current)]


def resolve(current,value):
    if value[6].get('binding_schema')!=SCHEMA:return value
    refs=value[6].get('binding_uses',[])
    if not refs:return value
    result=copy.deepcopy(value);names={};inputs=operation_inputs(current)
    for kind,row,field,operand,ident in refs:
        if ident not in names:names[ident]=inputs.resolved(current,ident)[1]
        obj,key=slot(result,kind,row,field,operand)
        if obj.get(key):raise ValueError('normalized source contains competing spelling')
        obj[key]=names[ident]
        if kind==4 and field in (0,1):
            loc,_,definition=inputs.resolved(current,ident)
            if loc['group']==LABELS:
                source=definition[int(loc['role'].split(':')[0])]
                # A generated defining label does not imply that every use
                # was generated (authored storage names are a real counter-
                # example). Keep the producer's exact use provenance. An
                # authored rename does explicitly withdraw generated spelling.
                if not source.get('name_is_generated'):obj.pop('name_is_generated',None)
    _metadata(result,names,encode=False)
    return result

def _strip(value,refs,names):
    result=copy.deepcopy(value)
    for kind,row,field,operand,ident in refs:
        obj,key=slot(result,kind,row,field,operand)
        if obj.get(key)!=names[ident]:raise ValueError('native binding spelling/slot differs')
        obj.pop(key,None)
        # This is native use provenance, not a second spelling. Declarations
        # have no label-origin field from which it could be reconstructed.
        # Label resolution still derives its current origin from the defining
        # label (and can therefore change it on an authored rename).
    _metadata(result,{name:ident for ident,name in names.items()},encode=True)
    result[6].update(binding_schema=SCHEMA,binding_uses=refs)
    return result

def uses(value):
    found=defaultdict(list)
    for kind,row,field,operand,ident in value[6].get('binding_uses',[]):found[ident].append([kind,row,field,operand])
    return found

def routes(owner,key,value):
    result={rprefix(owner,ident)+key:dc.sha(dc.canonical(slots)) for ident,slots in uses(value).items()}
    coverage=value[6].get('binding_coverage')
    if coverage not in ('complete','unknown'):raise ValueError('source producer naming coverage absent')
    if coverage=='unknown':result[unknown_prefix(owner)+key]={'state':'unknown','source_meaning':dc.sha(dc.canonical(value))}
    return result

class AcceptedBindingInputs:
    """One exact input-definition loan shared by a generation's producers.

    Only native defining roles/import names can request these primary facts.
    Neither this loan nor its resolved values authorize another root/frame;
    publication still authenticates the original consumed extents freshly.
    """
    def __init__(self,current):
        self.current=current;self.frame=_frame();self.pin=current.root_binding
        self.headers={};self.locations={};self.imports={};self.definitions={}
        self.coverage=state(current)
        self.closed=False
    def require(self,current):
        if self.closed or current is not self.current or _frame() is not self.frame or current.root_binding!=self.pin:
            raise ValueError('binding input generation owner/root/lifetime differs')
    def close(self):
        self.closed=True
        self.headers.clear();self.locations.clear();self.imports.clear();self.definitions.clear()
    def subject(self,current,owner,name,key,role):
        self.require(current)
        from .definition_append_current import mk
        if (name,key) not in self.headers:self.headers[name,key]=current.access.metadata(current.tree,mk(owner,name,key))
        metadata=self.headers[name,key]
        scope=(*_scope(owner,current),name,key,role)
        if scope not in self.frame.binding_ids:
            self.frame.binding_ids[scope]=(metadata or {}).get('binding_ids',{}).get(role) or uuid.uuid4().hex
        return self.frame.binding_ids[scope]
    def location(self,current,ident):
        self.require(current)
        if ident not in self.locations:self.locations[ident]=current.access.get(current.tree,bkey(current.owner,ident))
        return self.locations[ident]
    def imported(self,current,name):
        self.require(current)
        if name not in self.imports:self.imports[name]=current.logical_namespace(name)
        return self.imports[name]
    def resolved(self,current,ident):
        self.require(current)
        from .definition_append_current import rk
        loc=self.location(current,ident)
        if loc is None:raise ValueError('missing accepted binding subject')
        key=(loc['group'],loc['key'])
        if key not in self.definitions:self.definitions[key]=current.access.get(current.tree,rk(current.owner,*key))
        value=self.definitions[key]
        if value is None or value['header'].get('binding_ids',{}).get(loc['role'])!=ident:
            raise ValueError('binding owner/definition differs')
        return loc,definition_name(value['body'],loc['role']),value['body']

    def selected_imports(self,cells):
        """Lend exact defining records for complete selected instruction sites.

        This proves neither a whole naming universe nor a type-consumer cone.
        The enclosing reducer owns that closure. Native capture must still
        produce and validate every replacement slot; global unknowns persist.
        """
        current=self.current;self.require(current)
        from . import definition_owned_program as owned
        if (self.coverage is None or self.coverage.get('coverage')!='owned-sites-v1'
                or self.coverage.get('imports')!='owner-qualified'):
            raise ValueError('selected source lacks accepted binding ownership')
        labels={};sites={}
        for key,value in cells.items():
            if (current.record(owned.GROUP,key)!=value or value[3]!=1 or
                    value[6].get('binding_schema')!=SCHEMA or value[6].get('binding_coverage')!='complete'):
                raise ValueError('selected instruction binding ownership is absent or unknown')
            selected=set()
            for ident in uses(value):
                loc,text,_=self.resolved(current,ident)
                if loc['group']==LABELS:
                    index,field=loc['role'].split(':')
                    if field not in ('name','storage_name'):raise ValueError('unknown source label role')
                    rows=current.record(LABELS,loc['key']);row=rows[int(index)]
                    if (row.get(field)!=text or loc['target']!=['source',row.get('source_section_index',0),row.get('source_offset',0)]):
                        raise ValueError('selected source label defining owner differs')
                    identity=(loc['key'],int(index));labels[identity]=row;selected.add(identity)
                elif loc['group']==DECLS and loc['target'][0]=='nominal':
                    # The same native policy producer owns before/after nominal
                    # declarations. Never import an old nominal expression as
                    # the changed result, or synthesize its defining spelling.
                    continue
                else:raise ValueError('selected source import needs complete defining-domain ownership')
            sites[value[1]]=selected
        return labels,sites


def source_binding_contribution(generation):
    """Typed native joins; source globals and imports have distinct roles."""
    proof=generation.get('source_bindings')
    if not isinstance(proof,dict) or proof.get('schema')!='native-source-bindings-v1' or not isinstance(proof.get('rows'),list):
        raise ValueError('native source import/binding ownership unavailable')
    symbols=generation['symbols'];expected={}
    for n,symbol in enumerate(symbols):
        if symbol['origin']==2 and symbol['declaration_kind']==4:expected[n]='include'
        elif '\\' in symbol['name']:expected[n]='local'
    seen=set();includes=[];locals_={}
    for row in proof['rows']:
        n=row.get('symbol')
        if type(n) is not int or n in seen or n not in expected or row.get('kind')!=expected[n]:raise ValueError('missing/duplicate/foreign source binding')
        seen.add(n)
        if row['kind']=='include':
            if set(row)!={'kind','symbol'}:raise ValueError('invalid native include ownership')
            includes.append(symbols[n]['name'])
        else:
            owner=row.get('owner_symbol')
            if set(row)!={'kind','symbol','owner_symbol'} or type(owner) is not int or not 0<=owner<len(symbols):raise ValueError('local owner import unavailable')
            parent,child=symbols[owner],symbols[n]
            if (child['origin']!=1 or parent['origin']!=1 or parent['section']!=child['section'] or parent['offset']>=child['offset'] or
                    child['name'].partition('\\')[0]!=parent['name'] or '\\' in parent['name']):raise ValueError('local namespace owner/target differs')
            locals_[n]=owner
    if seen!=set(expected):raise ValueError('incomplete native source import/binding contribution')
    return includes,locals_


def source_imports(plan):
    from amiga_reversing.disasm.source_package import source_include_inputs
    if type(plan) is not NativePlan or plan not in _frame().binding_plans.get(_scope(plan.owner,plan.current),[]):raise ValueError('source import plan lifetime differs')
    paths=plan.include_paths
    if not paths:return []
    root=dc.cb._platform_include_dir_for_listing('amiga-raw',dc.ROOT)
    rows=source_include_inputs('',root,literal_paths=paths,
        read=lambda path:resources.read(path,category='source-import'))
    return [{'path':path,'size':len(data),'sha256':dc.sha(data)} for path,data,_ in rows]


def require_source_imports(rows):
    root=dc.cb._platform_include_dir_for_listing('amiga-raw',dc.ROOT).resolve()
    seen=set()
    from amiga_reversing.disasm.source_package import _path
    for row in rows:
        if set(row)!={'path','size','sha256'} or row['path'] in seen:raise ValueError('invalid source import identity')
        seen.add(row['path']);path=(root/_path(row['path'])).resolve()
        if not path.is_relative_to(root):raise ValueError('source import escapes configured SDK')
        resources.read(path,size=row['size'],sha256=row['sha256'],category='source-import')


def body_binding_uses(generation):
    """Consume native source-site import classification, never parse spelling."""
    bodies=generation.get('body_units',[])
    if not bodies:return [],set()
    contribution=generation.get('body_bindings')
    if not isinstance(contribution,dict) or contribution.get('schema')!='native-source-body-bindings-v1':
        raise ValueError('native body import contribution unavailable')
    rows=contribution.get('rows')
    if not isinstance(rows,list) or len(rows)!=len(bodies):raise ValueError('incomplete native body import ownership')
    uses=[];unknown=set()
    for index,(row,body) in enumerate(zip(rows,bodies,strict=True)):
        point=(body['section_index'],body['source_offset'])
        if set(row)!={'section','offset','size','state','uses'} or (row['section'],row['offset'],row['size'])!=(*point,body['source_size']):
            raise ValueError('native body producer coordinate differs')
        if row['state'] not in ('complete','unknown'):raise ValueError('unknown native body contribution state')
        if row['state']=='unknown':unknown.add(point)
        refs=row['uses']
        if not isinstance(refs,list) or len(refs)>1:raise ValueError('duplicate body import')
        label=(body.get('selected_owner') or body.get('fragment_context_owner') or {}).get('label')
        if row['state']=='complete' and bool(label)!=bool(refs):raise ValueError('omitted native body label import')
        for use in refs:
            if set(use)!={'field','symbol'} or use['field']!=0 or type(use['symbol']) is not int or not 0<=use['symbol']<len(generation['symbols']):
                raise ValueError('invalid native body import')
            symbol=generation['symbols'][use['symbol']]
            owner=body.get('selected_owner') or body.get('fragment_context_owner') or {}
            target=owner.get('source_owner_start',0) if owner.get('has_source_owner_span') else point[1]
            if symbol['name']!=label or symbol['origin']!=1 or (symbol['section'],symbol['offset'])!=(point[0],target):
                raise ValueError('native body import target/spelling differs')
            uses.append({'kind':5,'row':index,'field':0,'operand':0,'symbol':use['symbol']})
    return uses,unknown

class NativePlan:
    def __init__(self,owner,generation,types,current=None,*,owns_definitions=False,inputs=None,declaration_producers=None):
        from .definition_append_current import stable_key,canonical_declaration
        self.include_paths,self.local_symbols=source_binding_contribution(generation)
        body_uses,unknown_bodies=body_binding_uses(generation)
        native_uses=(*generation['uses'],*body_uses)
        slots=set()
        rows={1:generation['globals']['expressions'],2:generation['globals']['declarations'],
            3:generation['globals']['labels'],4:generation['instructions'],5:generation.get('body_units',[])}
        for use in native_uses:
            if set(use)!={'kind','row','field','operand','symbol'} or any(type(v) is not int or v<0 for v in use.values()):
                raise ValueError('invalid native binding use')
            kind,row,field,operand,symbol=(use[k] for k in ('kind','row','field','operand','symbol'))
            slot=(kind,row,field,operand)
            if kind not in rows or row>=len(rows[kind]) or symbol>=len(generation['symbols']) or slot in slots:
                raise ValueError('invalid or duplicate native binding use')
            slots.add(slot)
        required=set()
        for row,value in enumerate(rows[4]):
            for field,name in enumerate(('encoding_operands','display_operands')):
                required.update((4,row,field,n) for n,operand in enumerate(value.get(name,[]))
                    if operand.get('symbol_ref',{}).get('has_name'))
                required.update((4,row,field+3,n) for n,operand in enumerate(value.get(name,[]))
                    if operand.get('symbol_ref',{}).get('has_symbolic_addend'))
            required.update((4,row,2,n) for n,_ in enumerate(value.get('symbol_accesses',[])))
        required.update((2,row,0,0) for row in range(len(rows[2])))
        for row,value in enumerate(rows[3]):
            required.add((3,row,0,0))
            if value.get('has_storage_label'):required.add((3,row,1,0))
        required.update((1,row,0,0) for row,value in enumerate(rows[1]) if value.get('outcome')==1 and not value.get('expression'))
        if not required<=slots:raise ValueError('incomplete native binding producer use coverage')
        self.owner,self.current=owner,current;self.generation=generation
        self.declaration_producers=declaration_producers
        self.names={};self.ids={};self.cells=defaultdict(list);self.body_complete=False;self.nominal_symbols={};self.unknown_bodies=unknown_bodies
        self.body_name_sites={(r['section'],r['offset'],r['size']) for r in generation.get('body_bindings',{}).get('rows',[]) if r['state']=='complete' and r['uses']}
        # The kernel reports these real declaration consumers, but this
        # source-cell slice does not yet own their replacement contribution.
        self.complete_names=not self.include_paths and not unknown_bodies and not any(u['kind']==2 and u['field']==1 for u in generation['uses'])
        if any(u['kind']==4 and u['field'] in (3,4) for u in generation['uses']):self.complete_names=False
        by_symbol=defaultdict(list);claim_targets={};site_counts=defaultdict(int);label_roles={}
        for index,row in enumerate(generation['globals']['labels']):
            key=stable_key(LABELS,row);label_roles[index]=site_counts[key];site_counts[key]+=1
        for use in native_uses:
            if use['kind']==3:
                row=generation['globals']['labels'][use['row']];key=stable_key(LABELS,row)
                role=str(label_roles[use['row']])+':'+('name' if use['field']==0 else 'storage_name')
                claim=(LABELS,key,role);by_symbol[use['symbol']].append(claim);claim_targets[claim]=definition_target(LABELS,row)
            elif use['kind']==2 and use['field']==0:
                raw={**generation['globals']['declarations'][use['row']],'name':generation['symbols'][use['symbol']]['name']}
                row=canonical_declaration(raw,types,declaration_producers)
                if row.get('kind') in (2,3) and not any(k in row for k in ('nominal_subject','nominal_type_name','definition_subject','definition_owner')):
                    self.complete_names=False
                claim=(DECLS,stable_key(DECLS,row),'name');by_symbol[use['symbol']].append(claim);claim_targets[claim]=definition_target(DECLS,row)
                if row.get('nominal_type_name'):self.nominal_symbols[use['symbol']]=row['nominal_type_name']
        for index,symbol in enumerate(generation['symbols']):
            claims=by_symbol[index]
            if not claims:
                # Selected generations import declarations; exact namespace is
                # authenticated by the producer read set and checked again here.
                claim=(inputs.imported(current,symbol['name']) if inputs is not None else current.logical_namespace(symbol['name'])) if current is not None else None
                if not isinstance(claim,dict):raise ValueError('native binding has no defining producer/import')
                ident=claim['binding_subject']
            else:
                candidates=[inputs.subject(current,owner,*claim) if inputs is not None else identity(owner,*claim,current) for claim in claims]
                # One native symbol can have a label and a declaration (or
                # two label roles). Co-own it only when their typed targets
                # agree, never merely because their rendered spelling does.
                targets=[];retained=set()
                for family,key,role in claims:
                    targets.append(claim_targets[family,key,role])
                    if current is not None:
                        from .definition_append_current import mk
                        header=(inputs.headers.get((family,key)) if inputs is not None else current.access.metadata(current.tree,mk(owner,family,key))) or {}
                        prior=header.get('binding_ids',{}).get(role)
                        if prior is not None:retained.add(prior)
                if any(target!=targets[0] for target in targets) or len(retained)>1:
                    raise ValueError('shared native definition has incompatible target/subject ownership')
                ident=next(iter(retained)) if retained else candidates[0]
                if current is not None and retained:
                    location=inputs.location(current,ident) if inputs is not None else current.access.get(current.tree,bkey(owner,ident))
                    if location is None or location['target']!=targets[0]:
                        raise ValueError('shared native definition changed accepted target')
                for claim in claims:_frame().binding_ids[(*_scope(owner,current),*claim)]=ident
                previous=(inputs.location(current,ident) if inputs is not None else current.access.get(current.tree,bkey(owner,ident))) if current is not None else None
                if owns_definitions and previous is not None and (previous['group'],previous['key'],previous['role']) not in claims:
                    raise ValueError('withdrawn defining owner requires complete binding replacement')
                selected=(previous['group'],previous['key'],previous['role']) if previous else min(claims,key=lambda c:(c[0]!=LABELS,c))
                _frame().binding_owners[(*_scope(owner,current),ident)]=selected
            self.ids[index]=ident;self.names[ident]=symbol['name']
        for use in native_uses:
            kind=use['kind']
            if kind not in (1,4,5):continue
            rows=generation['instructions'] if kind==4 else generation.get('body_units',[]) if kind==5 else generation['globals']['expressions']
            row=rows[use['row']];key=(row.get('source_section_index',row.get('section_index',0)),row.get('source_offset',0))
            self.cells[key].append((use,self.ids[use['symbol']]))
        self.global_names_complete=self.complete_names
        self.scope_owners={self.ids[child]:generation['symbols'][parent] for child,parent in self.local_symbols.items()}
        self.scope_bindings={self.ids[child]:self.ids[parent] for child,parent in self.local_symbols.items()}
        self.positions=sorted(self.cells)
        self.instructions={(r.get('source_section_index',0),r.get('source_offset',0)):r for r in generation['instructions']}
    def nominal_uses(self,name):
        result=[]
        for use in self.generation['uses']:
            if use['kind'] not in (1,4) or self.nominal_symbols.get(use['symbol'])!=name:continue
            rows=self.generation['instructions'] if use['kind']==4 else self.generation['globals']['expressions']
            row=rows[use['row']]
            result.append({'kind':use['kind'],'source_offset':row.get('source_offset',0),
                'section_index':row.get('source_section_index',0),'field':use['field'],'operand':use['operand'],
                'binding_subject':self.ids[use['symbol']]})
        return result
    def normalize(self,value):
        section,start,size,kind=value[:4];refs=[]
        if kind!=1 and not self.body_complete:
            if self.current is None:raise ValueError('body name contribution is unknown')
            from . import definition_owned_program as owned
            old=owned.at(self.current,start)[2]
            if old[:5]!=value[:5] or old[6].get('binding_schema')!=SCHEMA:
                raise ValueError('changed body needs complete native name contribution')
        expressions=self.generation['globals']['expressions']
        lo=bisect_left(self.positions,(section,start));hi=bisect_left(self.positions,(section,start+size))
        for position in self.positions[lo:hi]:
            offset=position[1]
            for use,ident in self.cells[position]:
                if use['kind']==4:
                    if kind!=1 or offset!=start:raise ValueError('native instruction binding escapes owned cell')
                    row=0
                elif use['kind']==5:
                    if kind==1 or offset!=start:raise ValueError('native body binding escapes owned cell')
                    row=0
                else:
                    wanted=expressions[use['row']]
                    matches=[n for n,e in enumerate(value[5]) if all(e.get(k,0)==wanted.get(k,0) for k in ('source_section_index','source_offset','kind','operand_index'))]
                    if len(matches)!=1:raise ValueError('native expression binding lacks exact owned slot')
                    row=matches[0]
                refs.append([use['kind'],row,use['field'],use['operand'],ident])
        normalized=_strip(value,refs,self.names)
        if kind==1:
            expected=self.instructions.get((section,start))
            if expected is not None:
                expected=copy.deepcopy(expected)
            def payload(row):
                # Emission ordinals are translated only at cold interchange.
                return {k:v for k,v in row.items() if k!='source_symbol_row'}
            if expected is None or payload(normalized[4])!=payload(expected):
                raise ValueError('owned instruction differs from native canonical payload')
        expected_expressions=[e for e in expressions if e.get('source_section_index',0)==section and start<=e.get('source_offset',0)<start+size]
        emission_only={'source_symbol_row','source_producer'}
        canonical=lambda rows:sorted(dc.canonical({k:v for k,v in r.items() if k not in emission_only}) for r in rows)
        if canonical(normalized[5])!=canonical(expected_expressions):
            raise ValueError('owned expressions differ from native canonical payload')
        return normalized

def register(current,programs,policies,*,inputs=None,selected_sites=None):
    if not hasattr(current,'store') or getattr(current.store,'backend',None)!='append-first':return ()
    coverage=inputs.coverage if inputs is not None else state(current)
    if coverage is None:return ()
    selected=inputs is not None and selected_sites is not None
    if coverage.get('source_names')!='complete' and not selected:return ()
    if selected:inputs.require(current)
    if not programs:return ()
    plans=_frame().binding_plans.setdefault(_scope(current.owner,current),[])
    added=[NativePlan(current.owner,program,policy['custom_structs'],current,inputs=inputs) for program,policy in zip(programs,policies,strict=True)]
    if selected:
        for plan in added:
            if not plan.complete_names or set(plan.instructions)!=set(selected_sites):
                raise ValueError('selected native binding output is incomplete or outside its owner')
            plan.global_names_complete=coverage.get('global_names')=='complete' and plan.complete_names
    plans.extend(added);return tuple(added)

class AcceptedSourcePreimage:
    """Exact primary before cells, never a producer for changed output.

    Binding coverage (including unknown) is retained verbatim. No native
    recapture or name inference is needed to subtract this owned contribution.
    """
    def __init__(self,current,cells):
        self.current=current;self.frame=_frame();self.pin=current.root_binding;self.owner=current.owner
        self.cells=cells
    def normalize(self,value,current):
        if self.current is None or self.frame is not _frame() or current.store is not self.current.store or current.owner!=self.owner or current.root_binding!=self.pin:
            raise ValueError('accepted source preimage exact root/operation differs')
        old=self.cells.get((value[0],value[1]))
        if old is None or value!=old[0]:raise ValueError('accepted source preimage payload differs')
        return old[1]
    def close(self):self.cells.clear();self.current=None;self.frame=None


def normalize(owner,value,current=None,plan=None):
    if type(plan) is AcceptedSourcePreimage:
        if owner!=plan.owner:raise ValueError('accepted source preimage owner differs')
        return plan.normalize(value,current)
    if plan is not None:
        point=(value[0],value[1])
        opaque=(point in plan.unknown_bodies or
            any(u['kind']==4 and u['field'] in (3,4) for u,_ in plan.cells.get(point,[])))
        if opaque:
            result=copy.deepcopy(value);result[6]['binding_coverage']='unknown'
            result[6].pop('binding_schema',None);result[6].pop('binding_uses',None)
            return result
        result=plan.normalize(value);result[6]['binding_coverage']='complete';return result
    candidates=[plan] if plan is not None else _frame().binding_plans.get(_scope(owner,current),[])
    errors=[]
    for candidate in reversed(candidates):
        if value[3]==1 and (value[0],value[1]) not in candidate.instructions:continue
        try:
            result=candidate.normalize(value);result[6]['binding_coverage']='complete';return result
        except (ValueError,KeyError) as error:errors.append(str(error))
    if value[6].get('binding_schema')==SCHEMA:
        refs=value[6].get('binding_uses',[])
        if current is not None:
            from .definition_append_current import rk
            from . import definition_owned_program as owned
            accepted=current.access.get(current.tree,rk(owner,owned.GROUP,owned.key(value[0],value[1])))
            # A schema marker never confers completeness on a new output.
            # Only the exact accepted preimage may bypass native production.
            if accepted is not None and accepted['body']==value:return value
            names={ref[4]:binding(current,ref[4])[1] for ref in refs}
            try:
                candidate=_strip(value,refs,names)
                if accepted is not None and accepted['body']==candidate:return candidate
            except ValueError:pass
    raise ValueError('source output lacks complete native binding contribution: '+str(errors[-1:]))

def require_routes(current,changes):
    """Seal reverse membership from the very same changed primary cells.

    Only affected cells and their old/new route keys are consumed; omitted or
    stale derived routes cannot be committed alongside a valid source body.
    """
    from .definition_append_current import rk
    from . import definition_owned_program as owned
    require_definition_outputs(current,changes)
    prefix=rk(current.owner,owned.GROUP,'')
    for path,record in changes.items():
        if not path.startswith(prefix):continue
        old=current.access.get(current.tree,path);key=path[len(prefix):]
        before={} if old is None else routes(current.owner,key,old['body'])
        after={} if record is None else routes(current.owner,key,record['body'])
        for route in before.keys()|after.keys():
            actual=changes[route] if route in changes else current.access.get(current.tree,route)
            if actual!=after.get(route):raise ValueError('incomplete owned reverse contribution')


def require_definition_outputs(current,changes):
    """Seal names, co-definitions and their namespace as one contribution.

    Borrow each needed exact-parent record once locally. No enumeration or
    cross-request state; the original fresh consumed-byte guard still owns
    these reads. Cold order is independent of symbol identity.
    """
    from .definition_append_current import rk
    borrowed={};owner=current.owner
    def before(key):
        if key not in borrowed:borrowed[key]=current.access.get(current.tree,key)
        return borrowed[key]
    def after(key):return changes[key] if key in changes else before(key)
    def definition(ident):
        location=after(bkey(owner,ident))
        if location is None:return None
        value=after(rk(owner,location['group'],location['key']))
        if value is None or value['header'].get('binding_ids',{}).get(location['role'])!=ident:
            raise ValueError('owned definition contribution is missing or stale')
        try:
            spelling=definition_name(value['body'],location['role'])
            row=value['body'] if location['role']=='name' else value['body'][int(location['role'].split(':')[0])]
        except (KeyError,IndexError,TypeError,ValueError) as error:
            raise ValueError('canonical defining spelling is absent') from error
        target=definition_target(location['group'],row)
        if target!=location['target']:raise ValueError('owned definition target differs')
        return spelling,{'binding_subject':ident,'target_subject':target}
    namespaces=(owner+SEP+'namespace'+SEP,owner+SEP+'source_import'+SEP)
    for key,value in changes.items():
        namespace=next((p for p in namespaces if key.startswith(p)),None)
        if namespace is not None:
            ident=value['binding_subject'] if value is not None else (before(key) or {}).get('binding_subject')
            resolved=definition(ident) if ident else None
            if value is not None:
                if resolved!=(key[len(namespace):],value) or namespace!=namespace_prefix(owner,value['target_subject']):raise ValueError('namespace lacks its exact defining output')
            elif resolved is not None and resolved[0]==key[len(namespace):]:
                raise ValueError('namespace removal retains a defining output')
        elif value is not None and any(key.startswith(rk(owner,family,'')) for family in DEFINITIONS):
            if 'alias_of' in value['header']:continue
            for ident in value['header'].get('binding_ids',{}).values():
                resolved=definition(ident)
                if resolved is None or after(namespace_prefix(owner,resolved[1]['target_subject'])+resolved[0])!=resolved[1]:
                    raise ValueError('defining output lacks complete namespace contribution')
                if key.startswith(rk(owner,LABELS,'')) and resolved is not None and '\\' in resolved[0]:
                    parent=value['header'].get('scope_binding');owner_definition=definition(parent) if parent else None
                    target=resolved[1]['target_subject']
                    if owner_definition is None or owner_definition[0]!=resolved[0].partition('\\')[0] or owner_definition[1]['target_subject'][:2]!=target[:2] or owner_definition[1]['target_subject'][2]>=target[2]:
                        raise ValueError('local defining output lacks exact namespace owner')

def full_input(document,current=None):
    from . import source_definition_records as sr,source_symbol_program as symbols
    dll=dc.cb._platform_file_dll(dc.ROOT)
    program,keep=sr.prepare_program(dll,document)
    symbols.require_numeric_bodies(dll,program,document)
    generation=sr.AcceptedProgramInput({k:document[k] for k in ('member','input','context','backend_sha256')},
        program.globals,program.instructions,program.instruction_count,keep).capture(dll)
    from .definition_append_current import declaration_producers
    producers=declaration_producers(document['policy'],document.get('source_presentation',{}),document['member'])
    plan=NativePlan(document['member'],generation,document['policy'].get('custom_structs',[]),current,owns_definitions=True,declaration_producers=producers)
    plan.body_complete=True
    presentation=document.get('source_presentation',{})
    base=presentation.get('base_layout',{})
    if (plan.unknown_bodies or base.get('slots') or base.get('groups') or
            presentation.get('absolute_ranges') or presentation.get('semantic_uses')):
        # These typed emitter/observation fields may carry names outside the
        # native instruction/expression slots. Exact payload coverage alone
        # cannot turn their missing reverse ownership into complete-empty.
        plan.complete_names=False
        if base.get('slots') or base.get('groups') or presentation.get('absolute_ranges') or presentation.get('semantic_uses'):plan.global_names_complete=False
    _frame().binding_plans.setdefault(_scope(document['member'],current),[]).append(plan)
    return plan,(generation,program,keep)

def finish(owner,name,rows,metadata,result,*,current=None,plan=None,definition_outputs=None):
    from .definition_append_current import rk,digest
    from . import definition_owned_program as owned
    auxiliary={}
    for key,row in rows.items():
        m=metadata[key]
        if name in DEFINITIONS:
            ids,entries=definition(owner,name,key,row,current);m['binding_ids']=ids;auxiliary.update(entries)
            value=copy.deepcopy(row)
            references={}
            for role,ident in ids.items():
                loc=entries[bkey(owner,ident)]
                if (loc['group'],loc['key'],loc['role'])!=(name,key,role):
                    references[role]=ident
                    if role=='name':value.pop('name',None)
                    else:
                        index,field=role.split(':');value[int(index)].pop(field,None)
            if references:m['binding_name_refs']=references
            if name==LABELS and plan is not None:
                parents=[plan.scope_owners[i] for i in ids.values() if i in plan.scope_owners]
                if parents:
                    if any((p['section'],p['offset'])!=(parents[0]['section'],parents[0]['offset']) for p in parents):raise ValueError('ambiguous native local source owner')
                    m['scope_key']=owned.key(parents[0]['section'],parents[0]['offset'])
                    subjects={plan.scope_bindings[i] for i in ids.values() if i in plan.scope_bindings}
                    if len(subjects)!=1:raise ValueError('ambiguous native local defining role')
                    m['scope_binding']=subjects.pop()
            elif name==LABELS and current is not None and any('\\' in r.get('name','') for r in row):
                prior=current.access.metadata(current.tree,rk(owner,name,key))
                if not isinstance(prior,dict) or prior.get('scope_key') is None:raise ValueError('qualified source lacks accepted owner contribution')
                m['scope_key']=prior['scope_key']
                if not prior.get('scope_binding'):raise ValueError('local source owner role unavailable')
                m['scope_binding']=prior['scope_binding']
            if name==LABELS:
                for item in value:
                    if item.get('identifier_definition'):item['identifier_definition'].pop('spelling',None)
        elif name==owned.GROUP:
            value=normalize(owner,row,current,plan)
            auxiliary.update(routes(owner,key,value))
        elif name.startswith('policy/') and name.split('/')[1] in NAMING and isinstance(row,dict) and row.get('name'):
            active=plan
            if active is None:
                active=next((p for p in reversed(_frame().binding_plans.get(_scope(owner,current),[])) if row['name'] in p.names.values()),None)
            claim=current.logical_namespace(row['name']) if current is not None else None
            if definition_outputs is not None:
                proposed=definition_outputs.get(owner+SEP+'namespace'+SEP+row['name'])
                if proposed is not None:
                    location=definition_outputs.get(bkey(owner,proposed['binding_subject']))
                    if location is None and current is not None:
                        location=current.access.get(current.tree,bkey(owner,proposed['binding_subject']))
                    if location is None or location['target']!=proposed['target_subject']:
                        raise ValueError('naming contribution lacks its defining output')
                    claim=proposed
            ident=next((i for i,n in active.names.items() if n==row['name']),None) if active is not None else None
            ident=ident or (claim.get('binding_subject') if isinstance(claim,dict) else None)
            if name=='policy/seeded_entities' and ident is not None:
                target=['source',row.get('hunk') or 0,row['addr']]
                if active is not None:
                    # A name-only authored input has no extent claim. Keep it
                    # literal for its complete producer, rather than inventing
                    # an empty body or borrowing a neighbouring body's proof.
                    end=row.get('end')
                    scope=(target[1],target[2],end-row['addr']) if type(end) is int else None
                    qualified=scope in active.body_name_sites and any(active.ids.get(i)==ident and symbol['origin']==1 and [symbol['section'],symbol['offset']]==target[1:] for i,symbol in enumerate(active.generation['symbols']))
                else:qualified=False
                # A selected replacement borrows the exact admitted primary's
                # proof, not a spelling match from an unrelated native plan.
                if current is not None and isinstance(claim,dict) and claim.get('target_subject')==target:
                    prior=current.access.metadata(current.tree,rk(owner,name,key))
                    qualified=qualified or isinstance(prior,dict) and prior.get('name_binding')==ident
                if not qualified:ident=None;m.pop('name_binding',None)
            value=copy.deepcopy(row)
            if ident is None:
                if name!='policy/seeded_entities':raise ValueError('authored name lacks an owned definition contribution')
            else:m['name_binding']=ident;value.pop('name')
        else:value=row
        result[rk(owner,name,key)]['value']=value
        m.update(logical_record_meaning=digest(value),record_bytes=len(dc.canonical(value)))
    for key,m in metadata.items():
        if 'alias_of' in m:
            primary=metadata[m['alias_of']]
            metadata[key]={**primary,'alias_of':m['alias_of'],'count':0}
    result.update(auxiliary)

def resolve_record(current,name,value,header):
    from . import definition_owned_program as owned
    if name==owned.GROUP:return resolve(current,value)
    if header.get('binding_name_refs'):
        value=copy.deepcopy(value)
        for role,ident in header['binding_name_refs'].items():
            text=binding(current,ident)[1]
            if role=='name':value['name']=text
            else:
                index,field=role.split(':');value[int(index)][field]=text
    if header.get('name_binding'):
        value=copy.deepcopy(value);value['name']=binding(current,header['name_binding'])[1]
    elif name==LABELS:
        value=copy.deepcopy(value)
        for row in value:
            if row.get('identifier_definition'):row['identifier_definition']['spelling']=row['name']
    return value

class AcceptedBindingReplacement:
    """One typed names-only definition replacement under complete input claims.

    Shares the ordinary batch/publisher. It owns no durable state or client.
    """
    def __init__(self,current,changes,claims,ranges,*,details,selector=None,selected=None):
        from .definition_append_store import PrimaryRecord
        self.frame=_frame();self.root=current.root_binding;self.owner=current.owner
        # The immutable primary record carries the writer's typed body/claim
        # contract. Flattening it to a generic DOM would persist a JSON value
        # where cold readers require a typed record.
        self.changes=MappingProxyType({k:v if type(v) is PrimaryRecord else resources.freeze(v) for k,v in changes.items()})
        self.claims=resources.freeze(claims)
        self.ranges=resources.freeze(ranges);self.details=resources.freeze(details)
        self.selector,self.selected=selector,resources.freeze(selected)
        from .definition_append_current import rk,sk,ok
        loc,_=binding(current,details['binding_subject'])
        if loc['group']!=LABELS:raise ValueError('naming result requires an owned label definition')
        permitted={rk(current.owner,LABELS,loc['key']),bkey(current.owner,details['binding_subject']),
            current.owner+SEP+'namespace'+SEP+details['old'],current.owner+SEP+'namespace'+SEP+details['new']}
        permitted.update(k for k in changes if k.startswith(target_prefix(current.owner,*loc['target'][1:])))
        for family in NAMING:
            name='policy/'+family
            permitted.update((sk(current.owner,name),ok(current.owner,name)))
            permitted.update(k for k in changes if k.startswith(rk(current.owner,name,'')))
        if set(changes)-permitted:raise ValueError('naming result changes an unowned source or semantic family')
        # Data policy names retain physical extent/interpretation. Alias
        # routes are derived by the existing primary writer from this one row.
        prefix=rk(current.owner,'policy/seeded_entities','')
        physical={k:v for k,v in changes.items() if k.startswith(prefix)}
        if physical:
            from .definition_append_current import selected_replacement
            before=(selected or {}).get('seeded_entities',[])
            if len(before)!=1 or before[0].get('type')!='data' or before[0].get('name')!=details['old']:
                raise ValueError('naming requires one existing physical assertion')
            after=[{**before[0],'name':details['new']}]
            expected=selected_replacement(current,'policy/seeded_entities',before,after,definition_outputs=changes)
            if physical!={k:v for k,v in expected.items() if k.startswith(prefix)}:
                raise ValueError('naming changed physical assertion semantics')
    def require(self,current,batch=None):
        from .definition_components import DefinitionDependencyConflict
        if self.frame is not resources.current() or self.owner!=current.owner:raise ValueError('binding replacement lifetime/owner differs')
        for key,wanted in self.claims.items():
            if current.access.get(current.tree,key)!=wanted:raise DefinitionDependencyConflict(['binding input '+key])
        for prefix,wanted in self.ranges.items():
            subtree=current.store.subtree(current.tree,prefix)
            if (subtree.meaning.hex() if subtree else None)!=wanted:raise DefinitionDependencyConflict(['binding consumer/namespace membership'])
        if self.selector is not None:
            try:actual=self.selector(current)
            except ValueError as error:raise DefinitionDependencyConflict(['binding closure changed']) from error
            if actual!=self.selected:raise DefinitionDependencyConflict(['binding positive/negative policy frontier'])
        if batch is not None and batch.native_results!=(self,):raise ValueError('binding result not owned by transaction')
        return True


class AcceptedLocalBinding:
    """Exact native defining-role loan for the shared authored reducer."""
    def __init__(self,current,policy,offset,parent,subject):
        self.current,self.frame,self.root=current,_frame(),current.root_binding
        self.policy,self.offset,self.parent,self.subject=policy,offset,parent,subject
    def require(self,metadata,payload,binary_source):
        from .definition_owned_program import key
        current=self.current;label=payload['label']
        if _frame() is not self.frame or current.root_binding!=self.root or metadata is not self.policy.metadata:
            raise ValueError('local binding lifetime/root/policy differs')
        at=label.get('owner_offset');d=current.manifest['groups'][LABELS]['chunks'][key(0,self.offset)]
        if label.get('scope')!='local' or label.get('hunk',0)!=0 or label.get('addr')!=self.offset or type(at) is not int or d.get('scope')!=[key(0,at),0] or d.get('scope_binding')!=self.parent:
            raise ValueError('local binding source/owner claim differs')
        parent,name=binding(current,self.parent);child,old=binding(current,self.subject)
        if parent['target']!=['source',0,at] or child['target']!=['source',0,self.offset] or old.partition('\\')[0]!=name:
            raise ValueError('local binding defining roles differ')
        rows=[r for r in metadata.seeded_code_labels if r.hunk==0 and r.addr==at]
        if len(rows)!=1 or rows[0].name!=name:raise ValueError('local namespace policy owner is incomplete')
        return True


def naming_inputs(current,offset,runtime):
    from .definition_append_current import sk,rk
    from . import definition_owned_program as owned,definition_physical_policy as physical,definition_policy_records as policies
    for family in ('custom_structs','entry_register_seeds','function_summaries','runtime_observation_views','runtime_data_ranges','memory_regions'):
        name='policy/'+family;spec=current.access.get(current.tree,sk(current.owner,name))
        if spec is None:continue
        if spec['mode']=='scalar':
            meta=current.access.metadata(current.tree,rk(current.owner,name,'$'))
            if not meta.get('complete_empty'):raise ValueError('unknown typed entry/call/alias consumer closure')
        elif spec['header']['count']:raise ValueError('typed entry/call/alias consumers require their producer')
    if policies.coordinate_rows(current,'seeded_code_entrypoints',offset,offset+1):raise ValueError('entry-owned naming requires complete entry contribution')
    before={'target_type':current.value('policy/target_type')}
    for family,addr in (('seeded_code_labels',offset),('absolute_code_labels',runtime)):
        name='policy/'+family;key=owned.key(0,addr);d=current.manifest['groups'][name]['chunks'].get(key)
        before[family]=[current.record(name,key,descriptor=d)] if d is not None else []
    before['seeded_entities']=physical.intersect(current,'seeded_entities',0,offset,offset+1)
    before['data_block_layouts']=physical.intersect(current,'data_block_layouts',0,offset,offset+1)
    if before['data_block_layouts']:raise ValueError('owner-backed label requires complete physical owner contribution')
    spec=current.access.get(current.tree,sk(current.owner,'policy/suppressed_seeded_items'))
    if spec['mode']!='scalar' or not current.access.metadata(current.tree,rk(current.owner,'policy/suppressed_seeded_items','$')).get('complete_empty'):
        raise ValueError('suppressed source names require explicit producer closure')
    before['suppressed_seeded_items']=[]
    # A qualified source site imports exactly its native-certified owner. This
    # is not nearest-label discovery or a whole policy family materialization.
    d=current.manifest['groups'][LABELS]['chunks'].get(owned.key(0,offset))
    scope=d.get('scope') if d else None
    if scope is not None and scope[0]!=owned.key(0,offset):
        parent=current.manifest['groups']['policy/seeded_code_labels']['chunks'].get(scope[0])
        if parent is None:raise ValueError('native local owner lacks authored namespace')
        before['seeded_code_labels'].append(current.record('policy/seeded_code_labels',scope[0],descriptor=parent))
    return before


def prepare_rename(current,directory,source,intents,comments,pending):
    from .definition_components import DefinitionDependencyConflict
    from .definition_append_current import rk,sk,selected_replacement
    from .definition_mutation_batch import MutationBatch
    from . import definition_owned_program as owned,definition_physical_policy as physical,definition_policy_records as policies
    from .source_symbol_program import PolicyInputs
    from amiga_reversing.disasm.effective_metadata import reduce_definition_label_intent,LABEL_DATA_POLICY_KEYS
    if comments or len(intents)!=1 or intents[0][0]!='label.rename':raise ValueError('binding replacement requires one authored naming intent')
    coverage=state(current)
    if coverage is None or coverage.get('source_names')!='complete' or coverage.get('runtime_references')!='complete_empty':
        raise ValueError('unknown source-name/runtime contribution; explicit wider producer required')
    request=intents[0][1]['label'];domain=request.get('address_domain','source');address=request['addr']
    offset=address if domain=='source' else address-current.manifest['header']['context']['load_address']
    if request.get('hunk',0)!=0 or not 0<=offset<len(current.raw):raise ValueError('binding context has no canonical source owner')
    key=owned.key(0,offset);group=current.manifest['groups'][LABELS]
    descriptor=group['chunks'].get(key)
    if descriptor is None:raise ValueError('label definition absent')
    rows=current.record(LABELS,key,descriptor=descriptor)
    if len(rows)!=1:raise ValueError('ambiguous definition requires explicit producer closure')
    label=rows[0]
    # Both visible and storage roles must be owned by this exact source site.
    # An unresolved/foreign alias cannot acquire rename permission from bytes.
    for role,_,target in roles(LABELS,rows):
        subject=descriptor.get('binding_ids',{}).get(role)
        if subject is None:raise ValueError('incomplete source definition role ownership')
        location,_=binding(current,subject)
        if location!={'group':LABELS,'key':key,'role':role,'target':target}:
            raise ValueError('alias definition requires explicit joint producer closure')
    if domain=='runtime' and label.get('runtime_address')!=address:raise ValueError('unresolved runtime/source binding')
    # Source entry and runtime alias are distinct defining roles at the same
    # physical site. The authored address domain selects the role; spelling
    # and equal byte addresses cannot substitute for that distinction.
    field='storage_name' if domain=='source' and label.get('has_storage_label') else 'name'
    ident=descriptor.get('binding_ids',{}).get('0:'+field)
    if not ident:raise ValueError('label has no stable binding subject')
    new=request['name'];old=label[field]
    local=request.get('scope')=='local'
    if not local and current.store.subtree(current.tree,current.owner+SEP+'namespace'+SEP+old+'\\') is not None:
        raise ValueError('joint source namespace replacement required for owner rename')
    if local:
        import re
        at=request.get('owner_offset')
        if type(at) is not int or descriptor.get('scope')!=[owned.key(0,at),0] or at>=offset or not re.fullmatch(r'\.[A-Za-z_][A-Za-z0-9_]*',new):
            raise ValueError('local rename lacks its exact native namespace owner')
        parent_id=descriptor.get('scope_binding')
        if parent_id is None:raise ValueError('native local owner role unavailable')
        location,parent_name=binding(current,parent_id)
        if location['target']!=['source',0,at] or '\\' in parent_name or old.partition('\\')[0]!=parent_name:
            raise ValueError('stale or ambiguous local namespace binding')
        new=parent_name+'\\'+new
    if new==old and not local:raise ValueError('binding spelling unchanged')
    destination=current.logical_namespace(new)
    if destination is not None and (new!=old or destination['binding_subject']!=ident):raise DefinitionDependencyConflict(['occupied destination name '+new])
    empty=('custom_structs','entry_register_seeds','function_summaries','runtime_observation_views','runtime_data_ranges','memory_regions')
    before=naming_inputs(current,offset,label.get('runtime_address',offset))
    identities={k:dc.sha(dc.canonical(before[k])) for k in LABEL_DATA_POLICY_KEYS}
    policy=PolicyInputs(before,before,{},identities)
    fields=reduce_definition_label_intent(directory,policy.metadata,intents[0][1],binary_source=source,
        intent_identity='current_definition:'+current.revision,policy_scope=policy,
        local_binding=AcceptedLocalBinding(current,policy,offset,parent_id,ident) if local else None)
    if len(fields)!=1 or next(iter(fields)) not in NAMING:raise ValueError('naming intent changes semantic owner/extent; broader producer required')
    if 'seeded_entities' in fields:
        a,b=before['seeded_entities'],fields['seeded_entities']
        if len(a)!=1 or len(b)!=1 or a[0].get('addr')!=offset or a[0].get('type')!='data' or a[0].get('name')!=old or b[0].get('name')!=new or {k:v for k,v in a[0].items() if k!='name'}!={k:v for k,v in b[0].items() if k!='name'}:
            raise ValueError('data-head naming needs one unchanged physical assertion')
    if 'seeded_entities' in fields:
        from .definition_physical_policy import key as physical_key
        header=current.access.metadata(current.tree,rk(current.owner,'policy/seeded_entities',physical_key('seeded_entities',before['seeded_entities'][0])))
        if (header or {}).get('name_binding')!=ident:raise ValueError('data-head naming requires its complete owned policy contribution')
    after=copy.deepcopy(rows);after[0][field]=new
    if field=='name':
        after[0].pop('name_is_generated',None)
        if after[0].get('identifier_definition'):after[0]['identifier_definition']['spelling']=new
    changes=selected_replacement(current,LABELS,rows,after)
    family=next(iter(fields));name='policy/'+family
    changes.update(selected_replacement(current,name,before[family],fields[family],definition_outputs=changes))
    claims={marker(current.owner):current.access.get(current.tree,marker(current.owner)),rk(current.owner,LABELS,key):current.logical_claim(LABELS,key),
        current.owner+SEP+'namespace'+SEP+new:None,current.owner+SEP+'namespace'+SEP+old:current.logical_namespace(old)}
    # Every consumed positive/absent policy row and unknown-domain header is
    # part of rebase, not just the source label that happened to be rendered.
    for family in (*empty,'target_type','suppressed_seeded_items'):
        k=sk(current.owner,'policy/'+family);claims[k]=current.access.get(current.tree,k)
    for family,addr in (('seeded_code_labels',offset),('absolute_code_labels',label.get('runtime_address',offset))):
        k=rk(current.owner,'policy/'+family,owned.key(0,addr));claims[k]=current.access.get(current.tree,k)
    ranges={}
    for prefix in (rprefix(current.owner,ident),unknown_prefix(current.owner)):
        subtree=current.store.subtree(current.tree,prefix);ranges[prefix]=subtree.meaning.hex() if subtree else None
    result=AcceptedBindingReplacement(current,changes,claims,ranges,details={'binding_subject':ident,'old':old,'new':new},
        selector=lambda view:naming_inputs(view,offset,label.get('runtime_address',offset)),selected=before)
    batch=MutationBatch.prepare(current,(),{'binding':ident},semantic={'binding_replacements':True,
        'declarations':{'before':[],'after':[]},'proof_keys':[],'authored':[result.details]},native_results=(result,))
    result.require(current,batch)
    changed=current.publish_batch(batch)
    pending.update(reconciliation={'scope':'accepted_binding_definition','whole_owner_document_materialized':False,
        'native_analysis_runs':0,'source_cells_rewritten':0,'binding_subject':ident})
    return changed


def incoming_sources(current,section,offset,*,symbol=None):
    ids=[]
    if symbol is not None:
        claim=current.logical_namespace(symbol)
        if claim is not None:ids=[claim['binding_subject']]
    else:
        prefix=target_prefix(current.owner,section,offset)
        ids=[current.access.get(current.tree,key) for key in current.store.keys(current.tree,prefix)]
    selected={}
    for ident in ids:
        selected.update(consumer_cells(current,ident))
    return [selected[k] for k in sorted(selected)]


def consumer_cells(current,ident):
    """Select and verify the defining source contributions for one subject.

    Incoming inspection and root deltas use the same authenticated membership;
    a route never supplies a body or a spelling of its own.
    """
    from . import definition_owned_program as owned
    prefix=rprefix(current.owner,ident)
    for path,wanted in current.store.items(current.tree,prefix):
        key=path[len(prefix):]
        record=current.logical_claim(owned.GROUP,key)
        if record is None:raise ValueError('reverse route lacks owned source contribution')
        actual=uses(record['body']).get(ident)
        if actual is None or dc.sha(dc.canonical(actual))!=wanted:
            raise ValueError('reverse route differs from owned source contribution')
        value=resolve(current,record['body'])
        if key!=owned.key(value[0],value[1]):raise ValueError('reverse source coordinate differs')
        yield key,value


def changed_source_cells(before,after,*,changed=None):
    """Root-to-root affected frontier: changed cells plus definition consumers.

    Spelling lives only at its definition. An unchanged physical source cell can
    therefore acquire a semantic delta. Select the union of its old and new
    consumers; each route is checked against that exact root's primary body.
    """
    from . import definition_owned_program as owned
    from .definition_append_current import rk
    if before.owner!=after.owner:raise ValueError('source frontier canonical owner differs')
    keys=set(changed[owned.GROUP] if changed is not None else before.manifest['groups'][owned.GROUP]['chunks'].changed_keys(after.manifest['groups'][owned.GROUP]['chunks']))
    identities=set()
    for family in DEFINITIONS:
        prefix=rk(before.owner,family,'')
        for path in ([prefix+key for key in changed[family]] if changed is not None else before.store.diff(before.tree,after.tree,prefix)):
            for current in (before,after):
                metadata=current.access.metadata(current.tree,path)
                if metadata is not None and 'alias_of' not in metadata:
                    identities.update(metadata.get('binding_ids',{}).values())
    selected=[]
    for current in (before,after):
        cells={}
        for ident in sorted(identities):cells.update(consumer_cells(current,ident))
        selected.append(cells)
        keys.update(cells)
    for current,cells in zip((before,after),selected):
        for key in sorted(keys-cells.keys()):
            record=current.logical_claim(owned.GROUP,key)
            if record is not None:
                value=resolve(current,record['body'])
                if key!=owned.key(value[0],value[1]):raise ValueError('source frontier coordinate differs')
                cells[key]=value
    return tuple([cells[k] for k in sorted(cells)] for cells in selected)


class AcceptedSourceDelta:
    """One operation-owned root comparison, shared by semantic delta consumers.

    The authenticated tree supplies changed keys, not rendered text or history.
    Bodies are borrowed only for changed source sites and true binding fan-out.
    No part of this selection can be reused at another root or operation.
    """
    def __init__(self,before,after):
        from .definition_append_current import SEP
        self.before,self.after=before,after
        self.frame=_frame();self.pins=(before.root_binding,after.root_binding)
        if before.owner!=after.owner:raise ValueError('source frontier canonical owner differs')
        prefix=before.owner+SEP
        self.records=defaultdict(set);self.families=set()
        for key in before.store.diff(before.tree,after.tree,prefix):
            parts=key[len(prefix):].split(SEP,2)
            if len(parts)==3 and parts[0]=='r':
                self.records[parts[1]].add(parts[2]);self.families.add(parts[1])
            elif len(parts)==2 and parts[0] in ('g','o'):self.families.add(parts[1])
        self.cells=changed_source_cells(before,after,changed=self.records)
    def require(self):
        if _frame() is not self.frame or self.pins!=(self.before.root_binding,self.after.root_binding):
            raise ValueError('source frontier root/operation changed')
    def keys(self,name):
        self.require();return sorted(self.records[name])
