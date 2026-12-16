"""Canonical physical claims owned by native source-site contributions.

One primary tree and publisher; no independently mutable consumer catalogue.
The native readonly/affine observations supply the routes and unknown barriers.
"""
import json
from dataclasses import dataclass
from . import definition_checkpoint as dc,definition_resources as resources
from . import definition_owned_program as owned,definition_binding_program as bindings
from .definition_append_current import SEP,rk,sk,group_values,selected_replacement
from .definition_components import DefinitionDependencyConflict
from amiga_reversing.disasm.behaviour_validation import LoadedSource
LOADED_SOURCE=LoadedSource(__file__)
SCHEMA='accepted-physical-participant-v1'

def auth():LOADED_SOURCE.require_current()
def prefix(owner):return owner+SEP+'physical_reads'+SEP
def unknown(owner):return owner+SEP+'physical_unknown'+SEP

def contributions(owner,key,value):
    auth()
    section,site,present,rows=value
    owned.observation_rows({'start':site,'end':site+1},value)
    if key!=owned.key(section,site) or present is not True:raise ValueError('physical source observation ownership absent')
    readonly=[r for r in rows if r['kind']==9]
    opaque=not readonly or any(r['resolved_type']!=1 for r in readonly)
    found={}
    for r in rows:
        if r['kind']!=10:continue
        if not r['has_source_root']:opaque=True;continue
        start=r['target']+r['displacement'];width=r['width']
        if not 0<=width<=16 or not 0<=start<2**32-max(1,width):opaque=True;continue
        for span in ((r['target_section'],r['target'],r['target']+1),(r['target_section'],start,start+max(1,width))):found[span]=None
    # These are domain claims, not the full proof record's nominal observations.
    data={'producer':[owner,section,site],'state':'unknown' if opaque else 'present' if found else 'complete_empty',
          'spans':[list(s) for s in sorted(found)]}
    result={}
    if opaque:result[unknown(owner)+key]=data
    from .definition_physical_policy import prefixes
    for sec,start,end in found:
        for coordinate in prefixes(start,end):result[prefix(owner)+f'{sec:08x}:'+coordinate+SEP+key]=data
    return result

def require_contributions(current,changes):
    stem=rk(current.owner,owned.PROOFS,'');expected={};affected=set()
    for key,value in list(changes.items()):
        if not key.startswith(stem):continue
        old=current.access.get(current.tree,key);local=key[len(stem):]
        a={} if old is None else contributions(current.owner,local,old['body'])
        b={} if value is None else contributions(current.owner,local,value['body'])
        expected.update(b);affected.update(a.keys()|b.keys())
    routes={key for key in changes if key.startswith((prefix(current.owner),unknown(current.owner)))}
    for path in affected|routes:
        actual=changes[path] if path in changes else current.access.get(current.tree,path)
        if actual!=expected.get(path):raise ValueError('incomplete physical observation contribution')

def range_claims(current,paths):
    """One authenticated walk; exact membership/absence, lazy independent bodies.

    The keys and child meanings are statements in authenticated routed pages.
    Any body actually consumed below remains in final fresh-byte verification.
    This proof belongs to precisely this root and operation, never a cache.
    """
    paths=tuple(sorted(set(paths)));selected=current.access.ranges(paths)
    claims={p:tuple(sorted((k,ref.meaning.hex()) for k,ref in selected.items(current.store,current.tree,p))) for p in paths}
    return selected,claims


def readers(current,spans):
    auth()
    paths={unknown(current.owner)}
    from .definition_physical_policy import prefixes
    for sec,start,end in spans:
        for coordinate in prefixes(start,end):
            paths.add(prefix(current.owner)+f'{sec:08x}:'+coordinate)
            for n in range(len(coordinate)):paths.add(prefix(current.owner)+f'{sec:08x}:'+coordinate[:n]+SEP)
    selected,claims=range_claims(current,paths)
    if claims[unknown(current.owner)]:raise ValueError('physical unknown/escape barrier; wider participant required')
    routes={k:current.access.get(current.tree,k) for k in selected.references}
    sites={owned.key(v['producer'][1],v['producer'][2]) for v in routes.values()}
    keys=[rk(current.owner,owned.PROOFS,k) for k in sites]
    current.access.prime(keys);proof_set=current.access
    proofs={k:current.access.get(current.tree,rk(current.owner,owned.PROOFS,k),selection=proof_set) for k in sites}
    contributions_by_site={k:contributions(current.owner,k,v['body']) for k,v in proofs.items() if v is not None}
    result={}
    for key,value in routes.items():
        p=value['producer']
        if p[0]!=current.owner or p[1]!=0:raise ValueError('foreign physical reader')
        source=owned.key(p[1],p[2])
        if contributions_by_site.get(source,{}).get(key)!=value:raise ValueError('physical reader differs from owned observations')
        if any(sec==section and a<end and start<b for sec,start,end in spans for section,a,b in value['spans']):result[p[2]]=value
    return result,claims


class Claims:
    """One operation-owned typed point/range frontier for a physical result."""
    def __init__(self,current):
        self.frame=resources.current();self.owner=current.owner;self.header=current.manifest['header']
        self.pin=current.root_binding;self.values={};self.ranges={};self.geometry={}
    def discovery(self,current):
        if self.frame is not resources.current() or self.pin!=current.root_binding or self.owner!=current.owner:
            raise ValueError('physical input discovery exact root/lifetime changed')
    def get(self,current,key):
        self.discovery(current)
        if key not in self.values:self.values[key]=current.access.get(current.tree,key)
        return self.values[key]
    def extent(self,current,key):
        self.discovery(current)
        record=current.access.get(current.tree,key)
        if record is None:raise ValueError('physical metadata owner absent')
        # The metadata domain needs stable placement, not a stale nominal
        # binding. Nominal changes are governed by the existing consumer and
        # array-adjacency frontier and may require a new after contribution.
        self.geometry[key]={k:v for k,v in record['body'].items() if k!='elements'}
    def range(self,current,path):
        self.discovery(current)
        if path not in self.ranges:self.ranges.update(range_claims(current,[path])[1])
    def require(self,current,*,derived_code=False,extra_keys=()):
        if self.frame is not resources.current() or self.owner!=current.owner or self.header!=current.manifest['header']:
            raise ValueError('physical participant owner/lifetime changed')
        wanted={k:v for k,v in self.values.items() if not (derived_code and k.startswith(rk(self.owner,owned.GROUP,'')) and v is not None and v['body'][3]==1)}
        keys=wanted.keys()|set(extra_keys)|self.geometry.keys()
        current.access.prime(keys)
        actual_points={k:current.access.get(current.tree,k) for k in keys}
        for k,v in wanted.items():
            if actual_points[k]!=v:raise DefinitionDependencyConflict(['physical input '+k])
        for key,geometry in self.geometry.items():
            record=actual_points[key]
            if record is None or {k:v for k,v in record['body'].items() if k!='elements'}!=geometry:
                raise DefinitionDependencyConflict(['physical metadata owner placement changed'])
        actual=range_claims(current,self.ranges)[1]
        if actual!=self.ranges:raise DefinitionDependencyConflict(['physical extent/reader/namespace frontier changed'])
        return actual_points


def metadata_coverage(current,claims,spans):
    """Import retained data ownership to close the native metadata domain.

    This is a read-only loan, not output ownership or a claim that an opaque
    body's semantic/identifier contribution is empty. Instruction producers and
    symbolic data require their own boundary contract and cannot fill a hole.
    Both the consumed cell and membership/absence are revalidated on rebase.
    """
    from . import definition_physical_policy as physical
    end=0;imports=[];gaps=[];paths=set()
    for section,start,stop in sorted(spans):
        if section!=0 or not 0<=start<stop<=len(current.raw):
            raise ValueError('physical native metadata coverage is foreign')
        cursor=end
        while cursor<start:
            entry=current.manifest['groups'][owned.GROUP]['chunks'].floor(owned.key(0,cursor))
            if entry is None:raise ValueError('physical metadata gap lacks accepted ownership')
            descriptor=entry;key=owned.key(0,descriptor['start'])
            if not descriptor['start']<=cursor<descriptor['end'] or 'source_site_size' in descriptor:
                raise ValueError('physical metadata gap crosses unknown or code ownership')
            cell=owned.read(current,descriptor);unit=owned.unit(cell)
            if unit['kind'] not in ('bytes','reserve') or cell[4] or cell[5]:
                raise ValueError('physical metadata gap needs a symbolic producer boundary')
            record=claims.get(current,rk(current.owner,owned.GROUP,key))
            if record is None or record['body']!=cell:
                raise ValueError('physical metadata gap ownership changed')
            last=min(start,descriptor['end']);gaps.append((0,cursor,last))
            imports.append({'key':key,'span':[descriptor['start'],descriptor['end']],
                'needed':[cursor,last],'kind':unit['kind'],
                'identifier_state':cell[6].get('identifier_contribution',{}).get('state','unknown'),
                'owned_output':False})
            for coordinate in physical.prefixes(cursor,last):
                for group in (owned.GROUP,'source_globals/labels','definitions/labels'):
                    paths.add(rk(current.owner,group,'00000000:'+coordinate))
                for p in ('x:00000000:'+coordinate,*['x:00000000:'+coordinate[:n]+'|' for n in range(len(coordinate))]):
                    paths.add(rk(current.owner,'source_globals/declarations',p))
            cursor=last
        end=max(end,stop)
    if paths:claims.ranges.update(range_claims(current,paths)[1])
    return (0,end),sorted(set(spans)|set(gaps)),imports


@dataclass(frozen=True)
class RestoredOwner:
    expected:object
    desired:object
    saved_seeds:object
    desired_seeds:object
    def get(self,key,default=None):return self.expected['layout_id'] if key=='layout_id' else default
    def __getitem__(self,key):
        if key=='layout_id':return self.expected[key]
        raise KeyError(key)


class AcceptedPhysicalPreimage:
    """One exact-root complete selected contribution from the primary writer.

    This imports accepted output, not a solver snapshot. Numeric/effect closure
    is separately certified by prepare_input; optional unknown observations and
    opaque name coverage are retained, never filled in from a missing record.
    New output still comes only from the normal native producer.
    """
    def __init__(self,inputs):
        current=inputs.current;self.frame=resources.current();self.pin=current.root_binding
        self.inputs=inputs;self.before=inputs.before
        inside=lambda r: r.get('source_section_index',0)==0 and inputs.lo<=r.get('source_offset',0)<inputs.hi
        self.source={'globals':{**self.before['source_globals'],
            'labels':[r for r in self.before['source_globals']['labels'] if inside(r)]},
            'units':self.before['source_selections']}
        self.labels=[r for r in self.before['definitions']['labels'] if r['section_index']==0 and inputs.lo<=r['offset']<inputs.hi]
        self.observed=self.before['source_dependencies']['rows']
        cells={};record_bytes=0
        for u in self.source['units']:
            key=owned.key(u['section_index'],u['source_offset'])
            record=current.access.get(current.tree,rk(current.owner,owned.GROUP,key))
            if record is None:raise ValueError('accepted physical source preimage absent')
            expr=[r for r in self.source['globals']['expressions'] if u['source_offset']<=r.get('source_offset',0)<u['source_offset']+u['source_size']]
            cells[u['section_index'],u['source_offset']]=(resources.freeze(owned.cell(u,expr)),record['body'])
            record_bytes+=record['header']['record_bytes']
        # Each site owns explicit complete contribution coverage; a missing
        # record cannot stand in for complete-empty effects or observations.
        for site in inputs.sites:
            record=current.access.get(current.tree,rk(current.owner,owned.PROOFS,owned.key(0,site)))
            if record is None:raise ValueError('accepted physical observation preimage absent')
            owned.observation_rows({'start':site,'end':site+1},record['body'])
        self.source_plan=bindings.AcceptedSourcePreimage(current,cells)
        self.details={'schema':'accepted-physical-preimage-v1','physical_pin':self.pin.record(),
            'owner':current.owner,'region':[inputs.lo,inputs.hi],'reader_sites':sorted(inputs.reader_sites),'source_sites':sorted(inputs.sites),
            'owned_source_cells':len(cells),'owned_observation_sites':len(inputs.sites),
            'owned_label_requests':len(self.labels),'unknown_name_cells':sum(v[1][6].get('binding_coverage')=='unknown' for v in cells.values()),
            'retained_source_record_bytes':record_bytes,
            'optional_observations':'unknown' if self.before['source_dependencies'].get('observed_inputs_unavailable') else 'present',
            'numeric_closure':'complete-readonly','name_coverage':'preserved-per-cell'}
        self.frame.policy_inputs.append(self)
    def require(self,before):
        if self.source is None or resources.current() is not self.frame or self.before is not before or self.pin!=self.inputs.current.root_binding:
            raise ValueError('accepted physical preimage root/operation differs')
        self.inputs.require(before,self.inputs.candidate)
        return self
    def close(self):
        self.source_plan.close();self.source=None;self.observed=None;self.labels=None;self.before=None
        self.inputs=None;self.frame=None


def prepare_input(self,current,parameters,directory,source):
    """Borrow only the native-certified caller closure and physical inputs."""
    auth()
    from . import definition_physical_policy as physical,definition_policy_records as policies
    from . import source_definition_records as sr,definition_type_scopes as scopes
    from amiga_reversing.disasm import restoration_owner_definitions as owners
    from amiga_reversing.disasm.target_metadata import TargetMetadata,target_metadata_json_payload
    self.primary=True;self.current=current;self.raw=current.raw;self.directory=directory;self.source=source
    self.parameters=resources.freeze(parameters)
    header=current.manifest['header'];self.claim_set=Claims(current)
    independent=self.claim_set.get(current,rk(current.owner,physical.GROUP,'$'))
    if independent is None or independent['body'].get('schema')!='accepted-independent-physical-inputs-v1':
        raise scopes.WiderAnalysisRequired('physical participant independently authored inputs absent')
    self.independent=independent['body']
    if any(self.independent['independent'][f] for f in owners.FAMILIES):
        raise scopes.WiderAnalysisRequired('physical participant has external/opaque authored inputs')
    self.entry=header['context']['entry_address']-header['context']['load_address']
    raw_observed=sr.dependency_rows_at(current,0,self.entry)
    programs=[r for r in raw_observed if r['kind']==18]
    if len(programs)!=1:raise ValueError('accepted physical preimage program ownership absent')
    wrapper=json.loads(programs[0]['semantic_inputs_json']);program=wrapper['native']
    from .definition_region_storage import binding
    if wrapper.get('binding')!=binding(header) or wrapper.get('native_sha256')!=dc.sha(dc.canonical(program)):
        raise ValueError('physical caller identity differs')
    if not program.get('complete'):
        # An actual opaque native subject needs the complete producer. A lone
        # incomplete program flag cannot authorize reconstruction over missing
        # or inconsistent accepted ownership (including a forged known graph).
        proofs=[ [r for r in (raw_observed if node['offset']==self.entry else
                    sr.dependency_rows_at(current,0,node['offset'])) if r['kind']==9]
                for node in program['code'] ]
        if not proofs or any(len(rows)!=1 for rows in proofs):
            raise ValueError('accepted physical preimage subject ownership incomplete')
        if any(rows[0]['resolved_type']!=1 for rows in proofs):
            raise scopes.WiderAnalysisRequired('accepted physical preimage caller closure unknown; complete generation required')
        raise ValueError('accepted physical preimage caller closure unknown without an opaque subject')
    self.sites={r['offset'] for r in program['code']};self.units=[];rows=[];source_keys=set()
    for r in program['code']:
        k,d,value=owned.at(current,r['offset']);u=owned.unit(value)
        if u['kind']!='instruction' or u['source_size']!=r['size']:raise ValueError('physical caller accepted source differs')
        self.units.append(u);source_keys.add(k)
        observation=sr.dependency_rows_at(current,0,r['offset'])
        if not observation:raise ValueError('accepted physical preimage observations absent; not complete-empty effects')
        rows.extend(observation)
    wanted=physical.owner(current,parameters.get('layout_id'))
    if wanted is None:raise ValueError('physical layout absent')
    self.changed_span=(wanted['hunk'],wanted['source_start'],wanted['source_end'])
    consumers,range_claims=readers(current,[self.changed_span]);self.reader_sites=set(consumers)
    if not self.reader_sites<=self.sites:raise scopes.WiderAnalysisRequired('outside physical caller requires coupled participant')
    self.claim_set.ranges.update(range_claims);self.claim_set.range(current,unknown(current.owner))
    if self.changed_span[0]!=0:raise ValueError('physical owner section differs')
    spans={self.changed_span}
    for r in rows:
        if r['kind']==10:
            if not r['has_source_root']:raise scopes.WiderAnalysisRequired('physical input root unknown')
            spans.add((r['target_section'],r['target'],r['target']+1))
            spans.add((r['target_section'],r['target']+r['displacement'],r['target']+r['displacement']+max(1,r['width'])))
        if r['kind']==2 and r.get('target_section')==0 and 0<=r.get('target',-1)<len(self.raw):spans.add((0,r['target'],r['target']+1))
    frontier_types={parameters.get('type_id')}|{(e.get('type_binding') or {}).get('bound_type_id') for e in wanted['elements']}
    if isinstance(parameters,RestoredOwner):frontier_types.update((e.get('type_binding') or {}).get('bound_type_id') for e in parameters.desired['elements'])
    frontier_types.discard(None)
    self.adjacent_types=frontier_types
    self.adjacency=adjacency(current,self.changed_span,frontier_types)
    frontier_spans={self.changed_span}|{physical.extent('seeded_entities',r) for r in self.adjacency.values()}
    self.owned_body_spans=frontier_spans
    spans.update(frontier_spans)
    frontier_readers,frontier_claims=readers(current,frontier_spans)
    if not set(frontier_readers)<=self.sites:raise scopes.WiderAnalysisRequired('coalescing frontier reaches an outside caller')
    self.reader_sites.update(frontier_readers);self.claim_set.ranges.update(frontier_claims)
    layouts={wanted['layout_id']:wanted}
    for section,start,end in spans:
        for v in physical.intersect(current,'data_block_layouts',section,start,end):layouts[v['layout_id']]=v
    types={parameters.get('type_id')}
    for v in layouts.values():types.update((e.get('type_binding') or {}).get('bound_type_id') for e in v['elements'])
    if isinstance(parameters,RestoredOwner):types.update(frontier_types)
    types.discard(None)
    self.types=[policies.row(current,'custom_structs',name) for name in sorted(types)]
    if any(t is None for t in self.types):raise ValueError('physical type import absent')
    from amiga_reversing.disasm.restoration_current_semantics import _check_type_scope
    _check_type_scope({'custom_structs':[]},{'custom_structs':self.types})
    for t in self.types:
        self.claim_set.get(current,rk(current.owner,'policy/custom_structs',t['name']))
    self.observed=owned.native_observation_types(rows,self.types,current.owner)
    # A closed native readonly graph is required. Name coverage is a separate
    # domain: an opaque body may be retained under exact type/owner imports.
    from amiga_reversing.disasm.restoration_owner_composition import _witness_rows
    _witness_rows({'definitions':{'spans':[{'section_index':0,'offset':u['source_offset'],'size':u['source_size']} for u in self.units]},'input':header['input']},{'rows':self.observed})
    default=json.loads(dc.canonical(target_metadata_json_payload(TargetMetadata(target_type='raw',entry_register_seeds=()))))
    policy={};self.fixed={}
    for family in TargetMetadata.__dataclass_fields__:
        name='policy/'+family
        if family in ('custom_structs','data_block_layouts','seeded_entities','entry_comments'):continue
        spec=current.access.get(current.tree,sk(current.owner,name))
        if spec is None:continue
        if family in policies.FAMILIES:
            if spec['header'].get('count',0):
                # Independent entries may exist, but this native program owns
                # precisely its entry/call graph. Claims select only its sites.
                selectors=policies.region_selectors(min(self.sites),max(self.sites)+1,types,[])
                selected=policies.checked_selection(current,policies.bind_reads(current.manifest['groups'],selectors))
                policy[family]=selected[family]
                for key in selectors[family]['keys']:self.claim_set.get(current,rk(current.owner,name,key))
                for p in selectors[family]['prefixes']:self.claim_set.range(current,rk(current.owner,name,p))
            else:
                policy[family]=[];self.claim_set.get(current,sk(current.owner,name))
        else:
            policy[family]=current.value(name)
            if spec['mode']=='scalar':self.claim_set.get(current,rk(current.owner,name,'$'))
            else:self.claim_set.range(current,rk(current.owner,name,''))
    policy={**default,**policy,'custom_structs':self.types,'data_block_layouts':list(layouts.values()),'seeded_entities':[],'entry_comments':[]}
    # Actual effective rows are solver inputs; only the changed participant's
    # intersecting projection is a publication dependency. Other literal
    # readonly annotations cannot affect this participant's address graph.
    entities={}
    for sec,start,end in spans:
        for v in physical.intersect(current,'seeded_entities',sec,start,end):entities[physical.key('seeded_entities',v)]=v
    policy['seeded_entities']=list(entities.values())
    self.projected_claims(current,[self.changed_span])
    from amiga_reversing.disasm.effective_metadata import reduce_definition_layout_intent
    model=TargetMetadata.from_dict(policy);ind_model=TargetMetadata.from_dict({**policy,**self.independent['independent']})
    allowed=set(owners.FAMILIES)|{'data_block_layouts'}
    if isinstance(parameters,RestoredOwner):
        # Reverse exactly the committed authored rows. Derived source/models
        # are recomputed by the same native producer against the current root.
        if wanted!=parameters.expected:raise DefinitionDependencyConflict(['inverse physical authored owner changed'])
        saved={physical.key('seeded_entities',r):r for r in parameters.saved_seeds}
        actual={physical.key('seeded_entities',r):r for r in policy['seeded_entities'] if physical.key('seeded_entities',r) in saved}
        if actual!=saved:raise DefinitionDependencyConflict(['inverse physical authored projection changed'])
        seed_keys=set(saved);following=[r for r in policy['seeded_entities'] if physical.key('seeded_entities',r) not in seed_keys]
        desired={physical.key('seeded_entities',r):r for r in parameters.desired_seeds}
        if any(physical.key('seeded_entities',r) in desired for r in following):raise DefinitionDependencyConflict(['inverse physical destination occupied'])
        candidate_policy={**policy,'data_block_layouts':[parameters.desired if r['layout_id']==wanted['layout_id'] else r for r in policy['data_block_layouts']],
            'seeded_entities':following+list(parameters.desired_seeds)}
    else:
        after=reduce_definition_layout_intent(directory,model,'target.data_block.element.set',parameters,binary_source=source,
            intent_identity='current_definition:'+self.origin_revision,independent_fields={f:getattr(ind_model,f) for f in owners.FAMILIES},accepted_owner=current.owner)
        wire=json.loads(dc.canonical(target_metadata_json_payload(after)))
        if any(wire.get(k)!=target_metadata_json_payload(model).get(k) for k in wire if k not in allowed):raise scopes.WiderAnalysisRequired('physical participant reducer changed external input')
        candidate_policy={**policy,**{k:wire[k] for k in allowed}}
    from amiga_reversing.disasm.authored_subjects import require_policy
    require_policy(policy,current.owner,required=True);require_policy(candidate_policy,current.owner,required=True)
    if any(candidate_policy[f] for f in owners.FAMILIES if f!='seeded_entities'):raise scopes.WiderAnalysisRequired('opaque physical projection output')
    # Native output is one contiguous owned range: main caller/callee plus the
    # touched physical owner. Unrelated admitted roots never enter this loan.
    self.lo=min(min(self.sites),self.changed_span[1]);self.hi=max(max(u['source_offset']+u['source_size'] for u in self.units),self.changed_span[2])
    selected=[];at=self.lo
    while at<self.hi:
        k,d,value=owned.at(current,at)
        if value[1]!=at:raise scopes.WiderAnalysisRequired('physical body partition crosses participant')
        unit=owned.unit(value)
        if unit['kind']=='instruction' and at not in self.sites:raise scopes.WiderAnalysisRequired('physical output crosses another code producer')
        selected.append(unit);source_keys.add(k);at+=unit['source_size']
    layout_spans={physical.extent('data_block_layouts',v) for v in layouts.values()}
    for layout in layouts.values():self.claim_set.extent(current,rk(current.owner,'policy/data_block_layouts',physical.key('data_block_layouts',layout)))
    source_spans=sorted(spans|layout_spans|{(0,self.lo,self.hi)})
    # The native metadata loan is a certified coordinate domain, independent
    # of the original byte object's extent. This producer currently consumes
    # a closed prefix; a hole is unknown, never an empty metadata interval.
    self.native_coverage,source_spans,self.metadata_imports=metadata_coverage(current,self.claim_set,source_spans)

    # Labels/declarations are selected by actual native physical coordinates
    # and stable nominal subjects, never emission ordinals.
    globals_={'schema':current.value('source_globals/schema'),'runtime_aliases':[]}
    labels,_=physical._selected_rows(current,'source_globals/labels',source_spans);globals_['labels']=labels
    expressions,_=physical._expressions(current,[(0,self.lo,self.hi)]);globals_['expressions']=expressions
    from .definition_append_current import canonical_declaration
    globals_['declarations']=[canonical_declaration(r,self.types) for r in physical._declarations(current,source_spans,self.types)]
    facts={}
    for family in ('facts','spans','labels','label_requests'):
        selected_rows,_=physical._selected_rows(current,'definitions/'+family,source_spans if family=='labels' else [(0,self.lo,self.hi)])
        if family in ('facts','spans'):selected_rows=[r for r in selected_rows if r['offset'] in self.sites]
        facts[family]=selected_rows
    provenance=current.value('source_dependencies')
    independent_cold={**self.independent,'schema':owners.SCHEMA,'projected_sha256':owners.fingerprint(policy)}
    self.before={**header,'policy':policy,'definitions':facts,'source_selections':selected,'source_globals':globals_,
        'source_dependencies':{**provenance,'rows':self.observed},physical.GROUP:independent_cold,
        'source_presentation':current.value('source_presentation'),'revision':current.revision}
    self.candidate={**self.before,'policy':candidate_policy,physical.GROUP:{**independent_cold,'projected_sha256':owners.fingerprint(candidate_policy)}}
    # Exact immutable code/affine certificate, not rendered spelling, authorizes
    # reuse across another nominal binding. Nominal observations remain owned
    # by the particular readers whose outputs this edit changes.
    self.models={u['source_offset']:[r for r in rows if r['consumer']==u['source_offset'] and r['kind'] in (9,10,18)] for u in self.units}
    for site in self.reader_sites:
        self.claim_set.get(current,rk(current.owner,owned.GROUP,owned.key(0,site)))
    # The body and layout remain exact; this includes opaque before inputs.
    for unit in selected:
        if unit['kind']!='instruction' and self.changed_span[1]<=unit['source_offset']<self.changed_span[2]:self.claim_set.get(current,rk(current.owner,owned.GROUP,owned.key(0,unit['source_offset'])))
    for name in ('source_globals/schema','source_dependencies'):
        self.claim_set.get(current,rk(current.owner,name,'$'))
    self.claim_set.get(current,rk(current.owner,'source_presentation','$'))
    aliases=self.claim_set.get(current,rk(current.owner,'source_globals/runtime_aliases','$'))
    if aliases is None or aliases['body']!=[]:
        raise ValueError('accepted physical preimage runtime alias contribution is not complete-empty')
    self.claim_set.get(current,bindings.marker(current.owner))


def projected_claims(self,current,spans):
    from . import definition_physical_policy as physical
    for family in ('data_block_layouts','seeded_entities'):
        name='policy/'+family
        for sec,start,end in spans:
            for coordinate in physical.prefixes(start,end):
                for p in (f'x:{sec:08x}:'+coordinate,*[f'x:{sec:08x}:'+coordinate[:n]+'|' for n in range(len(coordinate))]):
                    self.claim_set.range(current,rk(current.owner,name,p))
        for value in (physical.intersect(current,family,*span) for span in spans):
            for r in value:self.claim_set.get(current,rk(current.owner,name,physical.key(family,r)))

def require_input(self,before,candidate):
    if before is not self.before or candidate is not self.candidate:raise ValueError('physical participant typed input identity changed')
    require_current(self,self.current)

def require_current(self,current,*,allow_frontier=False,derived_code=False):
    # Discovery and output sealing already proved these logical claims at this
    # exact immutable root in this operation. Consume that proof directly;
    # reopening the same routes cannot strengthen it. This never reuses a byte
    # freshness check: the publisher still freshly authenticates every consumed
    # and produced extent, mutable original/tool and locked HEAD independently.
    if current.root_binding==self.claim_set.pin:
        self.claim_set.discovery(current)
        return False
    keys={site:rk(current.owner,owned.PROOFS,owned.key(0,site)) for site in self.models}
    actual_points=self.claim_set.require(current,derived_code=derived_code,extra_keys=keys.values())
    group=current.manifest['groups'][owned.PROOFS];owned.require_header(group,owned.PROOFS)
    if group['scope']!=[0,len(current.raw)]:raise ValueError('physical observation scope differs')
    for site,wanted in self.models.items():
        record=actual_points[keys[site]]
        if record is None:raise DefinitionDependencyConflict(['physical observations absent'])
        rows=owned.observation_rows({'start':site,'end':site+1},record['body'])
        actual=[r for r in rows if r['kind'] in (9,10,18)]
        if sorted(map(dc.canonical,actual))!=sorted(map(dc.canonical,wanted)):
            raise DefinitionDependencyConflict(['physical caller/affine input changed'])
    changed=adjacency(current,self.changed_span,self.adjacent_types)!=self.adjacency
    if changed and not allow_frontier:raise DefinitionDependencyConflict(['physical adjacent same-subject array boundary changed'])
    return changed

def capture_output(self,result,a,b,observed):
    self.native_output=(result,a,b,observed)

def namespace(self,document):
    # Native context may borrow unrelated literal names; only imported names
    # that survive into this participant's changed outputs are publication claims.
    # The owned output seal below selects those actual dependencies.
    return None  # Actual owned outputs seal their positive/absence imports below.

class Result:
    """One producer-owned typed physical delta, sealed before publication."""
    def __init__(self,current,changes,inputs):
        from types import MappingProxyType
        from .definition_append_store import PrimaryRecord
        self.frame=resources.current();self.owner=current.owner
        self.changes=MappingProxyType({k:v if type(v) is PrimaryRecord else resources.freeze(v) for k,v in changes.items()})
        self.inputs=inputs
    def require(self,current,batch=None,*,allow_frontier=False):
        if self.frame is not resources.current() or current.owner!=self.owner:raise ValueError('physical result lifetime/owner differs')
        frontier_changed=require_current(self.inputs,current,allow_frontier=allow_frontier)
        if batch is not None and batch.native_results!=(self,):raise ValueError('physical output not owned by batch')
        return frontier_changed
    def publication_changes(self,current,batch):
        changed=self.require(current,batch,allow_frontier=True)
        original=compose_collections(current,self.changes,self.inputs.collections)
        if not changed:return original
        # Only the changed exact-root array frontier may be reinterpreted. All
        # authored/type/reader/namespace and numeric inputs were checked above.
        from .definition_physical_policy import AcceptedPhysicalBinding
        refreshed=AcceptedPhysicalBinding(current,self.inputs.parameters,self.inputs.directory,self.inputs.source,
            origin_revision=self.inputs.origin_revision)
        refreshed.native_preparation=self.inputs.native_preparation
        try:
            updated,work=produce(refreshed)
            replacement,_=prepare_result(refreshed,updated,[])
        except Exception as error:
            from .definition_type_scopes import WiderAnalysisRequired
            if isinstance(error,WiderAnalysisRequired):
                diagnostic=getattr(error,'owned_region_failure',{})
                self.propagation={'native_paired_runs':1,'refused':True,'native_failure':diagnostic,'root':current.root_binding.record()}
                raise DefinitionDependencyConflict(['array frontier incomplete: '+str(error)]) from error
            raise
        result=replacement.native_results[0]
        result.require(current,replacement)
        fresh=compose_collections(current,result.changes,refreshed.collections)
        keys=original.keys()|fresh.keys();current.access.prime(keys)
        baseline={k:current.access.get(current.tree,k) for k in keys}
        patch={k:fresh.get(k,baseline[k]) for k in keys if original.get(k,baseline[k])!=fresh.get(k,baseline[k])}
        # Reuse authored policy/placement bytes, never replace them with a
        # new candidate from a moved HEAD. Only producer-owned projections vary.
        if any(k.startswith(current.owner+SEP+'r'+SEP+'policy/') or k.startswith(current.owner+SEP+'g'+SEP) or
               k.startswith(current.owner+SEP+'o'+SEP) for k in patch):
            raise DefinitionDependencyConflict(['array propagation changed authored or cold ownership'])
        merged={**original,**patch}
        self.propagation={'native_paired_runs':1,'native_invocations':1,'native_semantic_runs':work['semantic_runs'],
            'native_work':work,'root':current.root_binding.record(),
            'changed_projection_records':len(patch),'retained_records':sum(k not in patch for k in original),
            'whole_owner_document_materialized':False,'code_sites':len(refreshed.sites),
            'frontier_producers':sorted(refreshed.adjacency),'superseded_projection_records':sum(k in original for k in patch)}
        # Long native propagation is off-lock. A compatible foreground edit
        # may have committed meanwhile; consume the already-computed outputs
        # against that exact new root once, without another solve or retry.
        latest=current.store.resolve()
        parent=(current if current.store.binding(latest)==current.root_binding else current.store.open_current(revision=current.store.binding(latest)))
        if parent.root_binding!=current.root_binding:
            result.require(parent,replacement)
            parent.access.prime(baseline);selected=parent.access
            for key,expected in baseline.items():
                if key in refreshed.collections:continue
                if parent.access.get(parent.tree,key,selection=selected)!=expected:
                    raise DefinitionDependencyConflict(['array propagation consumed output changed'])
            summaries=compose_collections(parent,result.changes,refreshed.collections)
            for key in refreshed.collections:merged[key]=summaries[key]
        self.publication_parent=parent
        self.propagation['publication_parent']=parent.root_binding.record()
        return merged


def prepare_result(inputs,updated,comments):
    from . import definition_physical_policy as physical,source_definition_records as sr
    from .definition_mutation_batch import MutationBatch
    current=inputs.current;raw,a,b,observed=inputs.native_output
    plans=[inputs.preimage.source_plan] if raw.get('semantic_runs')==1 else []
    for program in raw['programs']:
        generation=program['generation']
        plan=bindings.NativePlan(current.owner,generation,inputs.types,current,owns_definitions=True)
        plan.body_complete=True
        from .source_symbol_program import require_source_bodies
        for unit in generation['body_units']:
            try:require_source_bodies({'source_selections':[unit]},numeric_bodies_proved=True)
            except ValueError:plan.unknown_bodies.add((unit['section_index'],unit['source_offset']))
        plans.append(plan)
    changes={}
    # Produce actual changed cell pairs. Complete native before/after output
    # includes unmodified context, but that context is not a publication write.
    left={u['source_offset']:u for u in inputs.before['source_selections']}
    right={u['source_offset']:u for u in updated['source_selections']}
    affected={k for k in left.keys()|right.keys() if left.get(k)!=right.get(k)}
    allowed=set(inputs.reader_sites)
    for phase in raw['programs']:
        g=phase['generation']
        for use in g['uses']:
            symbol=g['symbols'][use['symbol']]
            if symbol['origin']==1 and symbol['section']==inputs.changed_span[0] and inputs.changed_span[1]<=symbol['offset']<inputs.changed_span[2] and use['kind'] in (1,4):
                row=g['instructions'][use['row']] if use['kind']==4 else g['globals']['expressions'][use['row']]
                allowed.add(row.get('source_offset',0))
    if any(u['kind']=='instruction' and k not in allowed for k in affected for u in (right.get(k,left.get(k)),)):
        raise ValueError('physical output escapes certified consumers: '+repr({'affected':sorted(affected),'allowed':sorted(allowed),'readers':sorted(inputs.reader_sites)}))
    before_cells=[];after_cells=[];prior={}
    for k in sorted(affected):
        for document,out in ((inputs.before,before_cells),(updated,after_cells)):
            u=next((u for u in document['source_selections'] if u['source_offset']==k),None)
            if u is None:continue
            if u['kind']!='instruction' and not any(section==u['section_index'] and lo<=k<hi for section,lo,hi in inputs.owned_body_spans):raise ValueError('physical output escapes body owner')
            expr=[r for r in document['source_globals']['expressions'] if k<=r.get('source_offset',0)<k+u['source_size']]
            out.append(owned.cell(u,expr))
        key=owned.key(0,k);prior[key]=current.access.metadata(current.tree,rk(current.owner,owned.GROUP,key))
    if [(c[0],c[1],c[2]) for c in before_cells]!=[(c[0],c[1],c[2]) for c in after_cells]:
        from .definition_type_scopes import WiderAnalysisRequired
        raise WiderAnalysisRequired('physical partition change needs complete owned generation')
    before_keys=[owned.key(c[0],c[1]) for c in before_cells]
    after_keys=[owned.key(c[0],c[1]) for c in after_cells]
    # Native owns every byte of the replaced partition. Its complete range
    # replacement may split/merge bodies, never span another physical owner.
    if sum(c[2] for c in before_cells)!=sum(c[2] for c in after_cells):raise ValueError('physical output extent coverage differs')
    blocks=({'before':before_keys,'after':after_keys},) if before_keys!=after_keys else ()
    changes.update(selected_replacement(current,owned.GROUP,before_cells,after_cells,
        binding_plans=plans,order_blocks=blocks))
    # Policies use the same reducer and selected primary row/alias codec.
    for family in physical.FAMILIES:
        l=inputs.before['policy'][family];r=updated['policy'][family]
        if l!=r:changes.update(selected_replacement(current,'policy/'+family,l,r))
    for family in ('labels','declarations'):
        l=inputs.before['source_globals'][family];r=updated['source_globals'][family]
        if l!=r:
            name='source_globals/'+family
            if family=='labels':
                # Site rows are a producer-local multiset.
                changes.update(selected_replacement(current,name,l,r,mode='site_rows'))
            else:changes.update(selected_replacement(current,name,l,r))
    if updated['definitions']['labels']!=inputs.before['definitions']['labels']:
        changes.update(selected_replacement(current,'definitions/labels',inputs.before['definitions']['labels'],updated['definitions']['labels'],mode='site_rows'))
    for family in ('facts','spans','label_requests'):
        if inputs.before['definitions'][family]!=updated['definitions'][family]:raise ValueError('physical edit changed unowned control contributions')
    # Only changed nominal/model contributions are replaced. The caller's
    # accepted program and numeric root proof remain unchanged across disjoint
    # scalar bindings. A shared consumer still has an exact output preimage.
    rows=owned.canonical_observation_types(updated['source_dependencies']['rows'],inputs.types,current.owner)
    for site in inputs.sites:
        key=owned.key(0,site);old_record=current.logical_claim(owned.PROOFS,key)
        following=[r for r in rows if r['consumer']==site]
        wanted=[0,site,True,following]
        if old_record['body']==wanted:continue
        # The accepted entry graph also owns converged contextual bounds. A
        # sequential adjacent edit can replace those actual native outputs;
        # moved-root reuse still requires every changed site's exact preimage.
        if site not in inputs.sites:raise ValueError('physical model escapes accepted caller closure')
        encoded=group_values(current.owner,owned.PROOFS,[wanted],'proofs',shape=[0,len(current.raw)])
        old_encoded=group_values(current.owner,owned.PROOFS,[old_record['body']],'proofs',shape=[0,len(current.raw)])
        for k in old_encoded.keys()|encoded.keys():
            if k in (sk(current.owner,owned.PROOFS),current.owner+SEP+'o'+SEP+owned.PROOFS):continue
            if old_encoded.get(k)!=encoded.get(k):changes[k]=encoded.get(k)
    # Seal exactly the names/subjects that are emitted by changed records.
    # Unchanged caller context is a numeric import, not a dependency on its
    # other physical owner's presentation. Destination absence is never skipped.
    for key,value in changes.items():
        if key.startswith(current.owner+SEP+'namespace'+SEP):inputs.claim_set.get(current,key)
        if key.startswith(rk(current.owner,owned.GROUP,'')) and value is not None:
            for ident in bindings.uses(value['body']):
                location=inputs.claim_set.get(current,bindings.bkey(current.owner,ident))
                if location is not None:
                    record=inputs.claim_set.get(current,rk(current.owner,location['group'],location['key']))
                    if record is None:raise ValueError('physical output import lacks defining subject')
                    name=bindings.definition_name(record['body'],location['role'])
                    inputs.claim_set.get(current,current.owner+SEP+'namespace'+SEP+name)
    inputs.output_preimages={key:current.access.get(current.tree,key) for key in changes}
    inputs.collections=collection_effects(current,changes)
    inputs.output_preimages={k:v for k,v in inputs.output_preimages.items() if k not in inputs.collections}
    for key,value in inputs.output_preimages.items():
        if key in inputs.claim_set.values and inputs.claim_set.values[key]!=value:raise ValueError('physical input/output preimage differs')
        inputs.claim_set.values[key]=value
    materialized_rows=sum(len(v) for v in inputs.before['definitions'].values())
    # The sealed typed changes/read set own publication now. Neither the
    # original nor a late solve retains competing named programs or candidate
    # documents through durability. The immutable input root remains held.
    inputs.preimage.close()
    inputs.native_output=None;inputs.before=None;inputs.candidate=None
    inputs.units=None;inputs.observed=None
    result=Result(current,changes,inputs)
    batch=MutationBatch.prepare(current,(),{},semantic={'binding_replacements':True,'declarations':{'before':[],'after':[]},'proof_keys':[],'authored':[]},native_results=(result,))
    return batch,{'scope':SCHEMA,'code_sites':len(inputs.sites),'reader_sites':sorted(inputs.reader_sites),'source_cells':len(affected),'materialized_definition_rows':materialized_rows,'changed_records':len(changes),'whole_owner_document_materialized':False}


def collection_effects(current,changes):
    """Derived collection counts/order are deltas, never whole-family claims.

    The actual keyed records and alias/namespace absence are independently
    consumed. No body is reconstructed to compose these collection summaries.
    """
    result={}
    for key,after in changes.items():
        if not key.startswith(current.owner+SEP+'g'+SEP):continue
        before=current.access.get(current.tree,key)
        if before is None or after is None:raise ValueError('physical collection membership unsupported')
        fields=('key_count','primary_count')
        def shape(spec):
            return {**{k:v for k,v in spec.items() if k not in (*fields,'order_identity','header')},
                'header':{k:v for k,v in spec['header'].items() if k not in ('count','next_ordinal')}}
        if shape(before)!=shape(after):raise ValueError('physical collection schema changed')
        result[key]=(before,after)
        name=key.split(SEP,2)[2];order=current.owner+SEP+'o'+SEP+name
        if order in changes:
            if name not in ('policy/seeded_entities','policy/data_block_layouts'):raise ValueError('physical cold membership needs complete owned generation')
            old_order=current.access.get(current.tree,order);new_order=changes[order]
            if [k for k in old_order['order'] if k in new_order['order']]!=[k for k in new_order['order'] if k in old_order['order']]:raise ValueError('physical order reinterpretation unsupported')
            result[order]=(old_order,new_order)
    return result


def compose_collections(current,changes,effects):
    result=dict(changes)
    for key,(before,after) in effects.items():
        actual=current.access.get(current.tree,key)
        if actual is None:raise DefinitionDependencyConflict(['physical collection removed'])
        if key.startswith(current.owner+SEP+'o'+SEP):
            removed=set(before['order'])-set(after['order']);added=set(after['order'])-set(before['order'])
            if not removed<=set(actual['order']) or added&set(actual['order']):raise DefinitionDependencyConflict(['physical ordered membership changed'])
            result[key]={'order':[k for k in actual['order'] if k not in removed]+[k for k in after['order'] if k in added]}
            continue
        def shape(v):
            return {**{k:x for k,x in v.items() if k not in ('key_count','primary_count','order_identity','header')},
                'header':{k:x for k,x in v['header'].items() if k not in ('count','next_ordinal')}}
        if shape(actual)!=shape(before):
            raise DefinitionDependencyConflict(['physical collection order/ownership changed'])
        following={**actual,'header':dict(actual['header'])}
        for field in ('key_count','primary_count'):following[field]+=after[field]-before[field]
        for field in ('count','next_ordinal'):
            if field in before['header']:following['header'][field]+=after['header'][field]-before['header'][field]
        if min(following['key_count'],following['primary_count'],following['header']['count'])<0:raise ValueError('physical collection delta underflow')
        order_key=current.owner+SEP+'o'+SEP+key.split(SEP,2)[2]
        if order_key in effects:
            old_order,new_order=effects[order_key];live_order=current.access.get(current.tree,order_key)
            removed=set(old_order['order'])-set(new_order['order']);added=set(new_order['order'])-set(old_order['order'])
            order={'order':[k for k in live_order['order'] if k not in removed]+[k for k in new_order['order'] if k in added]}
            following['order_identity']=dc.sha(dc.canonical(order))
        elif actual.get('order_identity')!=before.get('order_identity'):raise DefinitionDependencyConflict(['physical collection order changed'])
        result[key]=following
    return result


def adjacency(current,span,types):
    """Exact positive and negative endpoints of each same-subject chain.

    Different subjects stop a chain. Each endpoint is queried through the
    existing physical-owner primary; no family or unrelated body is walked.
    Native production remains the authority on actual coalescence eligibility.
    """
    from . import definition_physical_policy as physical
    section,start,end=span;found={};seen=set();pending=[(t,start,end) for t in types]
    while pending:
        t,start,end=pending.pop()
        if (t,start,end) in seen:continue
        seen.add((t,start,end))
        for a,b in ((max(0,start-1),start+1),(max(0,end-1),min(len(current.raw),end+1))):
            if a>=b:continue
            for row in physical.intersect(current,'seeded_entities',section,a,b):
                extent=physical.extent('seeded_entities',row)
                if extent is not None and row.get('struct_name')==t and (extent[2]==start or extent[1]==end):
                    key=physical.key('seeded_entities',row);found[key]=row
                    pending.append((t,extent[1],extent[2]))
    return found


def produce(inputs):
    """The same native paired producer; no artifact wrapper or second solver.

    Its accepted input is exact-root/frame owned and validates preimage output.
    The real request/byte counters include this explicit propagation work.
    """
    from . import source_definition_records as records
    dll=dc.cb._platform_file_dll(dc.ROOT)
    return records.reconcile_owned_binding(inputs.before,inputs.candidate,inputs.raw,dll,accepted_inputs=inputs)


def inverse_collections(current,before,after,changes,conflicts):
    """Compose only derived physical collection summaries for exact inverse.

    Every semantic leaf remains an exact saved-output claim. New readers and
    same-subject adjacent arrays are genuine dependencies, not count merges.
    """
    if any(not key.startswith(current.owner+SEP) for key in changes):return None
    # A full generation can change cold declaration membership. Its exact
    # inverse remains the normal transaction inverse, not a physical-summary
    # composition whose algebra only owns these two policy collections.
    if any(key.startswith(current.owner+SEP+'o'+SEP) and
            key.split(SEP,2)[2] not in ('policy/seeded_entities','policy/data_block_layouts') for key in changes):return None
    layouts=rk(current.owner,'policy/data_block_layouts','')
    rows=[(key,desired,current.store.get(after,key)) for key,desired in changes.items()
          if key.startswith(layouts) and not key[len(layouts):].startswith(('x:','n:','t:'))]
    if not rows:return None
    spans=[];types=set()
    for key,desired,saved in rows:
        for record in (desired,saved):
            if record is None or 'alias_of' in record['header']:return None
            row=record['body'];spans.append((row['hunk'],row['source_start'],row['source_end']))
            for element in row['elements']:
                name=(element.get('type_binding') or {}).get('bound_type_id')
                if name:types.add(name)
    allowed={'policy/seeded_entities','policy/data_block_layouts','source_globals/labels','source_globals/declarations',
             'definitions/labels',owned.GROUP,owned.PROOFS}
    for key in changes:
        parts=key.split(SEP,3)
        if len(parts)>=3 and parts[1] in ('g','o','r') and parts[2] not in allowed:return None
    saved=current.store.open_current(revision=current.store.binding(after))
    for span in set(spans):
        if readers(saved,[span])[0]!=readers(current,[span])[0] or adjacency(saved,span,types)!=adjacency(current,span,types):
            raise DefinitionDependencyConflict(['inverse physical reader/adjacent boundary changed'])
    # Restored nominal imports retain their actual subject and definition.
    for name in types:
        key=rk(current.owner,'policy/custom_structs',name)
        if current.access.get(current.tree,key)!=current.store.get(after,key):raise DefinitionDependencyConflict(['inverse physical type import changed'])
    effects=collection_effects(saved,changes)
    if any(key not in effects for key in conflicts):raise DefinitionDependencyConflict(['inverse physical output changed'])
    return compose_collections(current,changes,effects)


def reconcile_inverse(current,before,after,changes,conflicts):
    """Exact-root coupled inverse; no whole-owner composition or replay."""
    if any(not k.startswith(current.owner+SEP) for k in changes):return None
    from . import definition_physical_policy as physical
    stem=rk(current.owner,'policy/data_block_layouts','')
    entries=[(k,v,current.store.get(after,k)) for k,v in changes.items() if k.startswith(stem) and k[len(stem):].startswith('l:')]
    if len(entries)!=1:return None
    key,old,saved=entries[0]
    if old is None or saved is None:return None
    desired,expected=old['body'],saved['body']
    if {k:v for k,v in desired.items() if k!='elements'}!={k:v for k,v in expected.items() if k!='elements'}:return None
    allowed={'policy/seeded_entities','policy/data_block_layouts','source_globals/labels','source_globals/declarations',
             'definitions/labels',owned.GROUP,owned.PROOFS}
    if any(len(p:=k.split(SEP,3))>=3 and p[1] in ('g','o','r') and p[2] not in allowed for k in changes):return None
    actual=physical.owner(current,expected['layout_id'])
    if actual!=expected:raise DefinitionDependencyConflict(['inverse physical authored owner changed'])
    saved_view=current.store.open_current(revision=current.store.binding(after))
    prior_view=current.store.open_current(revision=current.store.binding(before))
    span=(expected['hunk'],expected['source_start'],expected['source_end'])
    def seeds(view):return physical.intersect(view,'seeded_entities',*span)
    restore=RestoredOwner(resources.freeze(expected),resources.freeze(desired),resources.freeze(seeds(saved_view)),resources.freeze(seeds(prior_view)))
    from .definition_physical_policy import AcceptedPhysicalBinding
    historic=AcceptedPhysicalBinding(saved_view,restore,current.store.target_directory,current.store.bound_source)
    changed=adjacency(current,span,historic.adjacent_types)!=historic.adjacency
    if not changed:return None
    # Same type/input/name/absence/consumer and numeric-code claims. Only
    # derived symbolic code and coalescing projection outputs may be different.
    require_current(historic,current,allow_frontier=True,derived_code=True)
    inputs=AcceptedPhysicalBinding(current,restore,current.store.target_directory,current.store.bound_source)
    updated,work=produce(inputs)
    batch,ledger=prepare_result(inputs,updated,[])
    result=current.publish_batch(batch)
    result.commit_profile['array_frontier_inverse']={'native_paired_runs':1,'native_work':work,'affected':ledger,
        'current_parent':current.root_binding.record(),'whole_owner_document_materialized':False}
    result.commit_profile['semantic_analysis_runs']=1+getattr(batch.native_results[0],'propagation',{}).get('native_paired_runs',0)
    return result
