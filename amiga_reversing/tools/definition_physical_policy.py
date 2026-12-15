"""Keyed physical definitions and their admitted projection/namespace relation.

The existing owner index stores the primary rows and aliases. Full policy lists
and the v1 fingerprint are cold interchange projections only; selected claims
bind rows, intersecting extents and complete name lookups at the same root.
"""
import copy
from collections import ChainMap
from . import definition_checkpoint as dc
from .definition_group_index import MetadataMap
from amiga_reversing.disasm.behaviour_validation import LoadedSource

LOADED_SOURCE=LoadedSource(__file__)
SCHEMA='accepted-physical-policy-v2'
FRONTIER_SCHEMA='accepted-source-frontier-policy-v3'

def authority_present(group):
    return group is not None and group.get('owner_policy_schema') in (SCHEMA,FRONTIER_SCHEMA)
ROWS='accepted-physical-rows-v1'
FAMILIES=frozenset(('data_block_layouts','seeded_entities'))
GROUP='source_policy_inputs'
NAME_SOURCES=('source_globals/labels','source_globals/declarations','source_globals/runtime_aliases')


def _auth():
    from .definition_resources import read
    read(LOADED_SOURCE.path,sha256=LOADED_SOURCE.sha256,category='tool-source')


def _hex(value):return value.encode('utf-8').hex()


def key(family,row):
    if family=='source_declarations':
        if row.get('kind')==1 and row.get('has_source_target'):
            return f"d:s:{row.get('section_index',0):08x}:{row.get('offset',0):08x}"
        if row.get('kind')==3 and row.get('nominal_type_plus_one'):
            return f"d:t:{row['nominal_type_plus_one']:08x}:{row.get('nominal_field_plus_one',0):08x}"
        return 'd:'+dc.sha(dc.canonical({k:v for k,v in row.items() if k!='source_symbol_row'}))
    if family=='data_block_layouts':return 'l:'+_hex(row['layout_id'])
    if family!='seeded_entities':raise ValueError('unknown physical family')
    end=row.get('end')
    return f"e:{row.get('hunk') or 0:08x}:{row['addr']:08x}:{0 if end is None else end+1:09x}:"+_hex(row.get('type') or '')


def extent(family,row):
    if family=='source_declarations':
        if not row.get('has_source_target'):return None
        start=row.get('offset',0);return row.get('section_index',0),start,start+1
    if family=='data_block_layouts':return row['hunk'],row['source_start'],row['source_end']
    start=row.get('addr');end=row.get('end')
    if type(start) is not int or start<0:return None
    return row.get('hunk') or 0,start,end if type(end) is int and end>start else start+1


def prefixes(start,end):
    from .definition_policy_records import interval_prefixes
    for p in interval_prefixes(start,end):yield p.removesuffix(':')


def aliases(family,row,primary):
    result=[];span=extent(family,row)
    if span is not None:
        section,start,end=span
        if not 0<=section<2**32 or not 0<=start<end<=2**32:raise ValueError('physical extent outside uint32')
        result.extend(f'x:{section:08x}:{p}|'+primary for p in prefixes(start,end))
    if row.get('name'):result.append('n:'+_hex(row['name'])+'|'+primary)
    if family=='source_declarations':
        if row.get('nominal_type_plus_one'):result.append(f"t:{row['nominal_type_plus_one']:08x}|"+primary)
        return result
    types=({(e.get('type_binding') or {}).get('bound_type_id') for e in row.get('elements',[])}
           if family=='data_block_layouts' else {row.get('struct_name')})
    result.extend('t:'+_hex(t)+'|'+primary for t in sorted(t for t in types if t))
    return result


def entry(family,row,ordinal,put):
    primary=key(family,row);span=extent(family,row)
    descriptor={**put([[ordinal,row]]),'count':1,'ordinal':ordinal}
    if span is not None:descriptor.update(section=span[0],start=span[1],end=span[2])
    return primary,aliases(family,row,primary),descriptor


def layout(path,rows,put):
    family='source_declarations' if path==['source_globals','declarations'] else path[1];chunks={}
    for ordinal,row in enumerate(rows):
        primary,other,descriptor=entry(family,row,ordinal,put)
        if primary in chunks:raise ValueError('ambiguous physical policy identity')
        chunks[primary]=descriptor
        chunks.update({a:{**descriptor,'count':0,'alias_of':primary} for a in other})
    return {'path':path,'kind':'paged-list','scope_keys':'physical','physical_policy':ROWS,
            'count':len(rows),'next_ordinal':len(rows),'chunks':chunks}


def eligible(family,rows):
    try:return len({key(family,r) for r in rows})==len(rows)
    except (KeyError,TypeError,ValueError):return False


def present(group):return group is not None and group.get('physical_policy')==ROWS


def row(current,family,primary,*,group=None,fresh=False):
    _auth();name='source_globals/declarations' if family=='source_declarations' else 'policy/'+family;group=group or current.manifest['groups'][name]
    if not present(group):raise ValueError('physical policy needs checked admission')
    descriptor=group['chunks'].get(primary)
    if descriptor is None:return None
    target=descriptor.get('alias_of',primary);owned=group['chunks'].get(target)
    if owned is None or 'alias_of' in owned:raise ValueError('missing physical primary')
    if hasattr(current,'logical_claim'):
        from .definition_policy_records import require_primary_route
        require_primary_route(descriptor,owned,target)
        value=current.record(name,target,descriptor=owned)
        if family=='source_declarations':
            from .definition_append_current import declaration_key,declaration_aliases
            actual=declaration_key(value);other=declaration_aliases(value,actual)
        else:actual=key(family,value);other=aliases(family,value,actual)
        if target!=actual or primary not in [actual,*other]:raise ValueError('logical physical row/route differs')
        for alias in other:
            route=group['chunks'].get(alias)
            if route is None or route.get('alias_of')!=target:raise ValueError('logical physical alias missing')
            require_primary_route(route,owned,target)
        return value
    if descriptor!={**owned,**({'count':0,'alias_of':target} if primary!=target else {})}:
        raise ValueError('physical alias differs from primary')
    from .definition_components import _read
    values=_read(current.store.root,owned) if fresh else current._chunk(name,owned)
    if len(values)!=1 or values[0][0]!=owned['ordinal']:raise ValueError('physical policy row count/order differs')
    value=values[0][1]
    actual,other,expected=entry(family,value,owned['ordinal'],lambda _: {k:owned[k] for k in ('sha256','size')})
    if actual!=target or expected!=owned or primary not in [target,*other]:raise ValueError('physical row/route differs')
    if any(group['chunks'].get(a)!={**owned,'count':0,'alias_of':target} for a in other):
        raise ValueError('missing physical extent/name dependency')
    return value


def full(current,name,group,*,fresh=False):
    if hasattr(current,'logical_claim'):
        # Enumeration belongs to the primary's checked cold order, not the
        # legacy component ordinals (selected descriptors deliberately have 0).
        cold=current.cold_order(name);values=[];seen=set()
        family='source_declarations' if name=='source_globals/declarations' else name.split('/')[1]
        for primary in cold['order']:
            value=row(current,family,primary,group=group,fresh=fresh)
            if family=='source_declarations':
                from .definition_append_current import declaration_aliases
                other=declaration_aliases(value,primary)
            else:other=aliases(family,value,primary)
            seen.update((primary,*other));values.append(value)
        if seen!=set(group['chunks']):raise ValueError('physical policy inventory differs')
        if family=='source_declarations':
            from .definition_append_current import native_declaration
            types=current.value('policy/custom_structs')
            values=[native_declaration(value,types) for value in values]
        return copy.deepcopy(values)
    family='source_declarations' if group['path']==['source_globals','declarations'] else group['path'][1];seen=set();values=[]
    for primary,descriptor in group['chunks'].items():
        if 'alias_of' in descriptor:continue
        value=row(current,family,primary,group=group,fresh=fresh)
        values.append((descriptor['ordinal'],primary,value));seen.update([primary,*aliases(family,value,primary)])
    if len(values)!=group['count'] or seen!=set(group['chunks']):raise ValueError('physical policy inventory differs')
    if family=='seeded_entities':values.sort(key=lambda v:v[1])
    else:values.sort(key=lambda v:v[0])
    if len({r[0] for r in values})!=len(values):raise ValueError('duplicate physical policy order')
    return [v for _,_,v in values]


def owner(current,identity):return row(current,'data_block_layouts','l:'+_hex(identity))


def intersect_keys(chunks,section,start,end):
    found=set()
    for p in prefixes(start,end):
        found.update(d.get('alias_of',k) for k,d in chunks.prefix_items(f'x:{section:08x}:'+p))
        for n in range(len(p)):
            found.update(d.get('alias_of',k) for k,d in chunks.prefix_items(f'x:{section:08x}:'+p[:n]+'|'))
    return sorted(found)


def intersect(current,family,section,start,end):
    group=current.manifest['groups'].get('policy/'+family)
    if not present(group):raise ValueError('physical extent needs checked admission')
    return [row(current,family,k,group=group) for k in intersect_keys(group['chunks'],section,start,end)]


def replace(current,family,before,after):
    from . import definition_components as cc
    name='source_globals/declarations' if family=='source_declarations' else 'policy/'+family
    group=current.manifest['groups'][name]
    if not present(group):raise ValueError('physical replacement needs checked admission')
    old={key(family,r):r for r in before};new={key(family,r):r for r in after}
    if len(old)!=len(before) or len(new)!=len(after):raise ValueError('duplicate physical replacement')
    changed={};removed=set();rank=group['next_ordinal']
    for primary in old.keys()|new.keys():
        descriptor=group['chunks'].get(primary)
        if primary in old:
            if row(current,family,primary)!=old[primary]:raise ValueError('physical replacement preimage changed: '+family+'/'+primary)
            ordinal=descriptor['ordinal'];removed.update([primary,*aliases(family,old[primary],primary)])
        else:
            if descriptor is not None:raise ValueError('physical replacement collision')
            ordinal=rank;rank+=1
        if primary in new:
            _,other,d=entry(family,new[primary],ordinal,lambda v:cc._put(current.store.root,v))
            changed[primary]=d
            changed.update({a:{**d,'count':0,'alias_of':primary} for a in other})
    return {**group,'count':group['count']+len(new)-len(old),'next_ordinal':rank,
            'chunks':group['chunks'].changed(changed,removed-changed.keys())}


def identity(group):
    if group['kind']=='value':return {'kind':'value','object':group['object']}
    if not isinstance(group['chunks'],MetadataMap):raise ValueError('physical authority requires primary indexed records: '+'/'.join(group['path']))
    return {k:v for k,v in group.items() if k not in ('chunks','order')}|{'chunks':group['chunks'].descriptor,
        **({'order':group['order']} if 'order' in group else {})}


def _indexed(root,groups,names):
    changed={}
    for name in names:
        group=groups[name]
        if group['kind']!='value' and not isinstance(group['chunks'],MetadataMap):
            changed[name]={**group,'chunks':MetadataMap.create(root,group['chunks'])}
    return changed


def namespace_entries(root,family,value):
    from . import definition_components as cc
    from amiga_reversing.disasm.restoration_owner_composition import _namespace
    doc={'source_globals':{k:([value] if k==family else []) for k in ('labels','declarations','runtime_aliases')}}
    names=_namespace(doc)
    # Source records own these claims. Multiplicity across distinct producers
    # survives removal of one contribution. Spelling is the native definition,
    # not a scan or rewrite of rendered operands.
    producer=dc.sha(dc.canonical({k:v for k,v in value.items() if k not in ('identifier_definition','source_symbol_row')}))
    return {'n:'+_hex(name)+'|'+family+'|'+producer:{**cc._put(root,[name,meaning]),'count':0,'namespace':True}
            for name,meaning in names.items()}


def source_cells_eligible(document):
    return (not any(r['kind']!=1 for r in document['source_globals']['expressions']) or
            all(type(r.get('source_symbol_row')) is int for r in document['source_globals']['expressions'] if r['kind']!=1))


class AuthorityAdmission(dict):
    def __init__(self,*args,removed=(),**kwargs):
        super().__init__(*args,**kwargs);self.removed=frozenset(removed)


def admit(root,document,groups,*,owned_bodies=None,admit_source_frontier=False):
    """Full producer/migration only. Never infer new permissions from old hashes."""
    _auth()
    from amiga_reversing.disasm import restoration_owner_definitions as owners,restoration_owner_composition as composition
    from . import definition_components as cc
    namespace_only=GROUP not in document
    if namespace_only:
        if not admit_source_frontier:return AuthorityAdmission()
        # Sparse validated source documents remain readable, but an omitted
        # policy family is not a producer-certified complete-empty frontier.
        # Only full normal admission supplies all physical projections.
        if any('policy/'+f not in groups for f in (*owners.FAMILIES,'data_block_layouts')):
            return AuthorityAdmission()
        # The full native source producer owns names even before a data-layout
        # model exists. This does not reconstruct hidden independent assertions
        # or certify any storage extent. Existing saved roots are not upgraded.
        if document['policy'].get('data_block_layouts') or 'symbol_program' in document['source_globals']:
            return AuthorityAdmission()
        document={**document,GROUP:{'schema':owners.SCHEMA,'input':document['input'],
            'backend_sha256':document['backend_sha256'],'independent':{f:[] for f in owners.FAMILIES},
            'projected_sha256':owners.fingerprint(document['policy'])}}
    owners.validate(document)
    from . import definition_owned_program as primary
    removed=set()
    source_cells=source_cells_eligible(document)
    # Complete accepted cells are the normal source authority for this coverage.
    # Static producers without a native emission identity remain explicitly wide.
    install_source_cells='symbol_program' not in document['source_globals'] and source_cells
    names=['policy/'+f for f in (*owners.FAMILIES,'data_block_layouts')]+list(NAME_SOURCES)
    changed=_indexed(root,groups,[n for n in names if n!='source_globals/declarations' or 'symbol_program' in document['source_globals']])
    if 'symbol_program' not in document['source_globals']:
        changed['source_globals/declarations']=layout(['source_globals','declarations'],document['source_globals']['declarations'],lambda v:cc._put(root,v))
        changed['source_globals/declarations']['chunks']=MetadataMap.create(root,changed['source_globals/declarations']['chunks'])
    for family in ('facts','spans'):
        name='definitions/'+family
        if groups[name].get('row_identity')!=cc.CONTROL_SITES:
            changed[name]=cc._group(root,['definitions',family],document['definitions'][family],control_sites=True)
    expression='source_globals/expressions'
    if (not install_source_cells and 'symbol_program' not in document['source_globals'] and
            expression in groups and groups[expression].get('source_site_schema')!='accepted-instruction-source-sites-v1'):
        from .definition_region_storage import partition_expressions
        e=partition_expressions(type('Store',(),{'root':root})(),document,groups[expression])
        changed[expression]={**e,'chunks':MetadataMap.create(root,e['chunks'])}
    if not install_source_cells and 'symbol_program' not in document['source_globals']:
        from . import definition_owned_program as primary
        consumers_={u['source_offset'] for u in document['source_selections'] if u['kind']=='instruction'}
        rows_=document.get('source_dependencies',{}).get('rows',[])
        if all(r['consumer'] in consumers_ and r.get('section',0)==0 for r in rows_):
            cold=primary.dependency_layout(document,lambda v:cc._put(root,v),path=['source_dependencies','rows'])
            changed['source_dependency_rows']={**cold,'chunks':MetadataMap.create(root,cold['chunks'])}
    if not install_source_cells and 'symbol_program' not in document['source_globals'] and primary.GROUP in groups:
        for name in primary.LEGACY:
            value=document
            path=['source_dependencies','rows'] if name=='source_dependency_rows' else name.split('/')
            for part in path:value=value[part]
            changed[name]=cc._group(root,path,value)
        removed.update({primary.GROUP,primary.PROOFS})
    if install_source_cells:
        proof=owned_bodies if owned_bodies is not None else primary.owned_body_proof(document)
        hot=primary.layout(document,lambda v:cc._put(root,v),owned=proof)
        cold=primary.dependency_layout(document,lambda v:cc._put(root,v))
        changed[primary.GROUP]={**hot,'chunks':MetadataMap.create(root,hot['chunks'])}
        changed[primary.PROOFS]={**cold,'chunks':MetadataMap.create(root,cold['chunks'])}
        removed.update(set(groups)&primary.LEGACY)
    effective=ChainMap(changed,groups)
    if not present(effective['policy/data_block_layouts']) or not present(effective['policy/seeded_entities']):
        raise ValueError('physical owner/projected rows require checked keyed admission')
    chunks={};counts={}
    for family in owners.FAMILIES:
        rows=document[GROUP]['independent'][family];counts[family]=len(rows)
        for ordinal,value in enumerate(rows):
            entry_key=f'i:{family}:'+dc.sha(dc.canonical(value))
            if entry_key in chunks:raise ValueError('duplicate independent physical assertion')
            descriptor={**cc._put(root,[[ordinal,value]]),'count':1,'family':family,'ordinal':ordinal}
            chunks[entry_key]=descriptor
            span=extent('seeded_entities',value) if family=='seeded_entities' else None
            if span is not None:
                chunks.update({f's:{span[0]:08x}:{p}|'+entry_key:{**descriptor,'count':0,'alias_of':entry_key}
                    for p in prefixes(span[1],span[2])})
            else:chunks['g:'+family+'|'+entry_key]={**descriptor,'count':0,'alias_of':entry_key}
    for family in ('labels','declarations','runtime_aliases'):
        for value in document['source_globals'][family]:
            chunks.update(namespace_entries(root,family,value))
    for owner_ in document['policy'].get('data_block_layouts',[]):
        if owner_.get('name'):
            k='n:'+_hex(owner_['name'])+'|policy-owner|'+_hex(owner_['layout_id'])
            chunks[k]={**cc._put(root,[owner_['name'],['source',owner_['hunk'],owner_['source_start']]]),'count':0,'namespace':True}
    for r in document[GROUP]['independent']['seeded_entities']:
        if r.get('name'):
            k='n:'+_hex(r['name'])+'|independent|'+dc.sha(dc.canonical(r))
            chunks[k]={**cc._put(root,[r['name'],['source',r.get('hunk') or 0,r['addr']]]),'count':0,'namespace':True}
    observed=document.get('source_dependencies',{}).get('rows',[])
    chunks.update(dependency_entries(root,observed,sites=[(u['section_index'],u['source_offset']) for u in document['source_selections'] if u['kind']=='instruction']))
    depname='accepted_source_dependencies' if 'accepted_source_dependencies' in effective and 'accepted_source_dependencies' not in removed else 'source_dependency_rows'
    deps=_indexed(root,effective,[depname]);changed.update(deps);effective=ChainMap(changed,groups)
    from .source_definition_records import nominal_frontier_coverage
    nominal,frontier_work=nominal_frontier_coverage(document)
    if primary.GROUP in effective:nominal={**nominal,'source_identity':identity(effective[primary.GROUP])}
    else:nominal={**nominal,'state':'unknown','reason':'source cells are not completely owned'}
    changed[GROUP]={'path':[GROUP],'kind':'paged-list','owner_policy_schema':FRONTIER_SCHEMA if namespace_only else SCHEMA,
        'binding':_binding(document),
        'count':sum(counts.values()),'independent_counts':counts,
        'contextual_inputs':any(document.get(n) for n in ('source_record_views','source_routine_inputs','source_expression_ownership')),
        'policy_fields':sorted(document['policy']),
        'unqualified_policy_fields':sorted(set(document['policy'])-set(__import__('amiga_reversing.disasm.target_metadata',fromlist=['TargetMetadata']).TargetMetadata.__dataclass_fields__)),
        'projection':{f:identity(effective['policy/'+f]) for f in (*owners.FAMILIES,'data_block_layouts')},
        'namespace_sources':{name:identity(effective[name]) for name in NAME_SOURCES},
        'source_authority':{n:identity(effective[n]) for n in (primary.GROUP,primary.PROOFS) if n in effective and n not in removed},
        'namespace_only':namespace_only,'nominal_coverage':nominal,
        'namespace_complete':'symbol_program' not in document['source_globals'],'dependency_source':{depname:identity(effective[depname])},'chunks':MetadataMap.create(root,chunks)}
    result=AuthorityAdmission(changed,removed=removed)
    result.frontier_work=frontier_work
    return result


def _binding(header):
    return {k:header[k] for k in ('member','input','backend_sha256','context','disk_owner_binding') if k in header}


def require(current):
    if hasattr(current,'logical_claim'):return current.authority()
    _auth();g=current.manifest['groups'].get(GROUP)
    if not authority_present(g):raise ValueError('physical policy needs versioned admission')
    if g['binding']!=_binding(current.manifest['header']):
        raise ValueError('physical policy canonical owner/input changed')
    for family,expected in g['projection'].items():
        if identity(current.manifest['groups']['policy/'+family])!=expected:raise ValueError('stale physical projection root')
    for name,expected in g.get('source_authority',{}).items():
        if name not in current.manifest['groups'] or identity(current.manifest['groups'][name])!=expected:raise ValueError('stale physical source generation')
    for name,expected in g.get('dependency_source',{}).items():
        if identity(current.manifest['groups'][name])!=expected:raise ValueError('stale physical consumer source')
    coverage=g.get('nominal_coverage',{})
    if coverage.get('state')=='complete' and coverage.get('source_identity')!=identity(current.manifest['groups']['accepted_source_program']):
        raise ValueError('stale source consumer class binding')
    for name,expected in g['namespace_sources'].items():
        if identity(current.manifest['groups'][name])!=expected:raise ValueError('stale physical namespace source')
    return g


def rebind_encoding(current,groups):
    """Existing explicit routing admission only: same records, new capability.

    Portable semantic proofs are not changed. Compare decoded child mappings
    before binding the physical relation to the newly authenticated indexes.
    Nothing here is used by ordinary saves or legacy history selection.
    """
    old=current.manifest['groups'].get(GROUP)
    if not authority_present(old):return groups
    require(current)
    result=dict(old)
    for field in ('projection','namespace_sources','source_authority','dependency_source'):
        bound={}
        for key in old.get(field,{}):
            name='policy/'+key if field=='projection' else key
            before=current.manifest['groups'][name];after=groups[name]
            logical=lambda g:{**g,**({'chunks':dict(g['chunks'])} if 'chunks' in g else {})}
            if logical(before)!=logical(after):raise ValueError('routing admission changed source authority records: '+name)
            bound[key]=identity(after)
        result[field]=bound
    if result.get('nominal_coverage',{}).get('state')=='complete':
        result['nominal_coverage']={**result['nominal_coverage'],'source_identity':identity(groups['accepted_source_program'])}
    return groups.changed({GROUP:result})


def interchange(current,*,policy=None):
    """Cold v1 DTO projection. The fingerprint is not saved normal authority."""
    from amiga_reversing.disasm import restoration_owner_definitions as owners
    g=require(current);independent={}
    if g.get('namespace_only'):raise ValueError('independent storage assertions are unknown')
    for family,count in g['independent_counts'].items():
        values=[]
        entries=[(d['ordinal'],k,d) for k,d in g['chunks'].prefix_items('i:'+family+':')]
        if sorted(n for n,_,_ in entries)!=list(range(count)):raise ValueError('missing independent physical definition')
        for n,k,d in sorted(entries):
            rs=current._chunk(GROUP,d)
            if len(rs)!=1 or rs[0][0]!=n or k!='i:'+family+':'+dc.sha(dc.canonical(rs[0][1])):
                raise ValueError('independent physical identity/order differs')
            values.append(rs[0][1])
        independent[family]=values
    if policy is None:policy={f:current.value('policy/'+f) for f in owners.FAMILIES}
    return {'schema':owners.SCHEMA,'input':g['binding']['input'],'backend_sha256':g['binding']['backend_sha256'],
            'independent':independent,'projected_sha256':owners.fingerprint(policy)}


def claim(current,spans,names,*,owner_ids=()):
    g=require(current);owners_={};entities={};lookups=[]
    if g.get('namespace_only') and (spans or owner_ids):
        raise ValueError('independent storage coverage is unknown; wider producer required')
    for section,start,end in spans:
        if not 0<=start<end<=current.manifest['header']['input']['size']:raise ValueError('physical claim outside canonical owner')
        owner_keys=intersect_keys(current.manifest['groups']['policy/data_block_layouts']['chunks'],section,start,end)
        entity_keys=intersect_keys(current.manifest['groups']['policy/seeded_entities']['chunks'],section,start,end)
        lookups.append([section,start,end,owner_keys,entity_keys])
        owners_.update({k:current.manifest['groups']['policy/data_block_layouts']['chunks'].get(k) for k in owner_keys})
        entities.update({k:current.manifest['groups']['policy/seeded_entities']['chunks'].get(k) for k in entity_keys})
    for name in owner_ids:
        k='l:'+_hex(name);owners_[k]=current.manifest['groups']['policy/data_block_layouts']['chunks'].get(k)
    if g.get('namespace_complete') is not True:raise ValueError('unknown physical namespace coverage')
    namespace={n:dict(g['chunks'].prefix_items('n:'+_hex(n)+'|')) for n in names}
    independent={k:d for k,d in g['chunks'].prefix_items('g:')}
    for section,start,end in spans:
        for p in prefixes(start,end):
            for prefix in [f's:{section:08x}:'+p,*[f's:{section:08x}:'+p[:n]+'|' for n in range(len(p))]]:
                independent.update(g['chunks'].prefix_items(prefix))
    return {'schema':SCHEMA,'binding':g['binding'],'owners':owners_,'entities':entities,'extents':lookups,'namespace':namespace,'independent':independent}


def namespace_claim(current,names):
    """Positive/absent names on the existing primary contribution index.

    No independent-storage or alias closure follows from a name claim. Several
    producers may support one meaning; removal must retain other contributors.
    """
    if hasattr(current,'logical_namespace'):
        return {'schema':'append-logical-namespace-v1','namespace':{name:current.logical_namespace(name) for name in sorted(set(names))}}
    g=require(current)
    if g.get('namespace_complete') is not True:raise ValueError('unknown source namespace coverage')
    return {'schema':'accepted-source-namespace-read-v1','binding':g['binding'],'namespace':{
        name:dict(g['chunks'].prefix_items('n:'+_hex(name)+'|')) for name in sorted(set(names))}}


def check_namespace(current,proof):
    actual=namespace_claim(current,proof['namespace'])
    if actual!=proof:raise ValueError('source namespace dependency changed')
    if proof.get('schema')=='append-logical-namespace-v1':return True
    meanings={}
    for name,contributions in proof['namespace'].items():
        meanings[name]=set()
        for d in contributions.values():
            value=current._chunk(GROUP,d)
            if len(value)!=2 or value[0]!=name:raise ValueError('source namespace contribution differs')
            meanings[name].add(dc.canonical(value[1]))
        if len(meanings[name])>1:raise ValueError('source namespace collision')
    return True


def check(current,proof):
    g=require(current)
    if proof.get('schema')!=SCHEMA or proof.get('binding')!=g['binding']:raise ValueError('physical policy dependency owner changed')
    actual=claim(current,[tuple(r[:3]) for r in proof['extents']],proof['namespace'])
    for primary in proof['owners']:
        actual['owners'][primary]=current.manifest['groups']['policy/data_block_layouts']['chunks'].get(primary)
    if actual!=proof:raise ValueError('physical policy dependency changed; widen or refresh')
    # Authentication includes every consumed row and every selected name, not
    # just the descriptor/root; final ObjectAccess rechecks those exact bytes.
    for family,selected in (('data_block_layouts',proof['owners']),('seeded_entities',proof['entities'])):
        for k,d in selected.items():
            if d is not None:row(current,family,k)
    for d in proof['independent'].values():current._chunk(GROUP,d)
    for name,contributions in proof['namespace'].items():
        meanings=set()
        for d in contributions.values():
            value=current._chunk(GROUP,d)
            if len(value)!=2 or value[0]!=name:raise ValueError('physical namespace dependency differs')
            meanings.add(dc.canonical(value[1]))
        if len(meanings)>1:raise ValueError('physical namespace collision')
    return True


def _source_rows(current,name,group,keys=None):
    if group['kind']=='value':
        values=current._chunk(name,group['object'])
        if not isinstance(values,list):raise ValueError('source contribution is not a list')
        return values
    if name=='source_dependency_rows' and group.get('schema')=='accepted-source-sites-v1':
        from .definition_owned_program import observations
        return [r for k,d in group['chunks'].items() if keys is None or k in keys for r in observations(current,d,name=name,group=group)]
    result=[]
    for k,d in (group['chunks'].items() if keys is None else ((k,group['chunks'].get(k)) for k in keys)):
        if d is None or d.get('alias_of'):continue
        values=current._chunk(name,d)
        result.extend(r for _,r in values) if group['kind']=='paged-list' and 'row_identity' not in group else result.extend(values)
    return result


def dependency_entries(root,rows,*,sites=()):
    """Index actual native reads/unknowns by their producer, no new inference."""
    from . import definition_components as cc
    chunks={}
    for r in rows:
        if r['kind'] not in (9,10):continue
        site=r['consumer'];section=r.get('section',0)
        unknown=(r['kind']==9 and r['resolved_type']!=1 or r['kind']==10 and not r['has_source_root'])
        if unknown:
            k=f'u:{section:08x}:{site:08x}:'+dc.sha(dc.canonical(r))
            chunks[k]={**cc._put(root,[section,site,'unknown']),'count':0,'dependency':True}
        if r['kind']!=10 or not r['has_source_root']:continue
        start=r['target']+r['displacement'];width=r['width']
        if type(width) is not int or not 0<=width<=16 or not 0<=start<=2**32-width:
            raise ValueError('native physical read has unbounded extent')
        spans=sorted(set(((r['target_section'],r['target'],r['target']+1),
                          (r['target_section'],start,start+max(1,width)))))
        value=[section,site,spans];primary=f'c:{section:08x}:{site:08x}:'+dc.sha(dc.canonical(value))
        descriptor={**cc._put(root,value),'count':0,'dependency':True}
        chunks[primary]=descriptor
        for target,lo,hi in spans:
            for p in prefixes(lo,hi):chunks[f'r:{target:08x}:{p}|'+primary]={**descriptor,'alias_of':primary}
    known={(r.get('section',0),r['consumer']) for r in rows if r['kind']==9}
    for section,site in set(sites)-known:
        chunks[f'u:{section:08x}:{site:08x}:absent']={**cc._put(root,[section,site,'absent']),'count':0,'dependency':True}
    return chunks


def _range_dependencies(chunks,spans):
    result={}
    for section,start,end in spans:
        for p in prefixes(start,end):
            for prefix in [f'r:{section:08x}:'+p,*[f'r:{section:08x}:'+p[:n]+'|' for n in range(len(p))]]:
                result.update(chunks.prefix_items(prefix))
    return result


def consumers(current,spans):
    g=require(current)
    if any(g['chunks'].prefix_items('u:')):
        from .definition_type_scopes import WiderAnalysisRequired
        raise WiderAnalysisRequired('unknown/escaping native dependency requires wider analysis')
    dependencies=_range_dependencies(g['chunks'],spans);sites=set()
    for d in dependencies.values():
        section,site,covered=current._chunk(GROUP,d)
        if section!=0:raise ValueError('foreign physical source consumer')
        sites.add(site)
    return sites,dependencies


def source_result_identity(results):
    from .definition_components import _publication_identity
    return tuple((_publication_identity(r.binding),_publication_identity(r.region),
        _publication_identity(r.selected),_publication_identity(r.native['instructions']),
        _publication_identity(r.effects.parts),r.retained_opaque,_publication_identity(r.native['storage']),
        _publication_identity({phase:r.native[phase] for phase in ('baseline_globals','candidate_globals') if phase in r.native}),
        _publication_identity([{k:v for k,v in p.items() if k!='work'} for p in r.native.get('canonical_programs',[])])) for r in results)


def readonly_source_replacement(base,changes,results):
    """Class preservation by the SAME native region generation, not a scan.

    This is source-class coverage, not purity or a pointee inference. Unknown
    domains retain their existing transfer meaning; unclosed/opaque writers
    cannot acquire this readonly output contribution.
    """
    from . import definition_owned_program as primary,source_definition_records as sr
    if not results or primary.GROUP not in changes:return False
    target=changes[primary.GROUP];before=base.manifest['groups'][primary.GROUP]
    covered=set()
    for result in results:
        if type(result) is not sr.AcceptedRegionResult or result.retained_opaque:return False
        if result.binding!={k:base.manifest['header'][k] for k in result.binding}:return False
        if result.native['storage'].get('complete') is not True or result.native['storage']['cells']:return False
        if any(p['direct_writes'] for p in result.effects.parts.values()):return False
        programs=result.native.get('canonical_programs')
        if programs is not None:
            if not isinstance(programs,list) or len(programs)!=2:return False
            if any(symbol['origin'] not in (1,2) for program in programs for symbol in program['symbols']):return False
        else:
            # The named transport is the same native nominal producer. Its
            # explicit globals (including empty arrays) close the slots that
            # the legacy instruction-only annotation deliberately calls unknown.
            # Do not invent a canonical program or promote missing output.
            for phase in ('baseline_globals','candidate_globals'):
                g=result.native.get(phase)
                if not isinstance(g,dict) or not {'expressions','declarations','runtime_aliases'}<=g.keys():return False
                if g['runtime_aliases'] or any(r['kind']!=1 for r in g['expressions']):return False
                if any(r['kind']!=3 or not r.get('nominal_type_plus_one') for r in g['declarations']):return False
        for old,new in zip(result.selected,result.native['instructions'],strict=True):
            key=primary.key(0,old['source_offset']);covered.add(key)
            a=primary.unit(primary.read(base,before['chunks'][key]));b=primary.read(base,target['chunks'][key])
            unit=primary.unit(b)
            if (a['instruction_definition']!=old['instruction_definition'] or
                    a['source_size']!=old['source_size'] or unit['kind']!='instruction' or
                    unit['instruction_definition']!=new['instruction_definition'] or
                    any(r['kind']!=1 for r in b[5])):return False
    return set(before['chunks'].changed_keys(target['chunks']))<=covered


def reconcile_changes(base,changes,removed,*,source_results=()):
    """Keep native producer relations in the same existing atomic transaction.

    Full admission supplies the whole checked authority. Selected writers give
    exact changed source/provenance cells; their old contributions are removed
    before adding new ones. A projected policy edit needs its real projector.
    """
    old=base.manifest['groups'].get(GROUP)
    if not authority_present(old):return changes
    if GROUP in changes:
        proposed=changes[GROUP]
        hot='accepted_source_program'
        if (hot in changes and proposed.get('nominal_coverage',{}).get('state')=='complete' and
                proposed['nominal_coverage'].get('source_identity')!=identity(changes[hot])):
            proposed={**proposed,'nominal_coverage':{**proposed['nominal_coverage'],'state':'unknown',
                'reason':'selected source producer did not certify the whole consumer class'}}
            return {**changes,GROUP:proposed}
        return changes
    if any(n.startswith('policy/') and n not in base.manifest['groups'] for n in changes):
        raise ValueError('new policy family needs complete owner input admission')
    if GROUP in removed:return changes
    affected=[n for n in NAME_SOURCES if n in changes or n in removed]
    depname='accepted_source_dependencies' if 'accepted_source_dependencies' in base.manifest['groups'] else 'source_dependency_rows'
    if any('policy/'+f in changes or 'policy/'+f in removed for f in old['projection']):
        raise ValueError('physical projection change requires complete owner producer contribution')
    hot_changed='accepted_source_program' in changes
    context_changed=any(n.split('/',1)[0] in ('source_record_views','source_routine_inputs','source_expression_ownership') for n in changes.keys()|set(removed))
    if not affected and depname not in changes and depname not in removed and not hot_changed and not context_changed:return changes
    require(base)
    from . import definition_components as cc
    effective=ChainMap(changes,base.manifest['groups'])
    updates=_indexed(base.store.root,effective,affected)
    effective=ChainMap(updates,effective);put={};discard=set()
    for name in affected:
        if name in removed:raise ValueError('native namespace producer cannot disappear without replacement')
        before=base.manifest['groups'][name];after=effective[name]
        if before['kind']!='value' and after['kind']!='value' and hasattr(after['chunks'],'changed_keys'):
            keys=set(before['chunks'].changed_keys(after['chunks']))
            a=_source_rows(base,name,before,keys);b=_source_rows(base,name,after,keys)
        else:a=_source_rows(base,name,before);b=_source_rows(base,name,after)
        family=name.rsplit('/',1)[1]
        for value in a:discard.update(namespace_entries(base.store.root,family,value))
        for value in b:put.update(namespace_entries(base.store.root,family,value))
    if depname in changes:
        before=base.manifest['groups'][depname];after=effective[depname]
        keys=set(before['chunks'].changed_keys(after['chunks'])) if hasattr(after['chunks'],'changed_keys') else before['chunks'].keys()|after['chunks'].keys()
        def observed(group):
            if depname=='accepted_source_dependencies':
                from .definition_owned_program import observations
                return [r for k in keys if (d:=group['chunks'].get(k)) is not None for r in observations(base,d)]
            return _source_rows(base,depname,group,keys)
        sites={(int(k[:8],16),int(k[9:],16)) for k in keys} if before.get('schema')=='accepted-source-sites-v1' else set()
        discard.update(dependency_entries(base.store.root,observed(before),sites=sites))
        put.update(dependency_entries(base.store.root,observed(after),sites=sites))
    chunks=old['chunks'].changed(put,discard-put.keys())
    # Complete lookup, including surviving contributions from another producer.
    for k in put:
        if not k.startswith('n:'):continue
        prefix=k.split('|',1)[0]+'|';meanings={dc.canonical(cc._read(base.store.root,d)[1]) for _,d in chunks.prefix_items(prefix)}
        if len(meanings)>1:raise ValueError('source namespace collision')
    authority={**old,'namespace_sources':{n:identity(effective[n]) for n in NAME_SOURCES},'chunks':chunks}
    if (hot_changed or context_changed or 'source_globals/runtime_aliases' in affected) and old.get('nominal_coverage',{}).get('state')=='complete':
        if context_changed or not readonly_source_replacement(base,changes,source_results):
            authority['nominal_coverage']={**old['nominal_coverage'],'state':'unknown',
                'reason':'source consumer class needs a complete native producer'}
    if context_changed:authority['contextual_inputs']=True
    if depname in changes:authority['dependency_source']={depname:identity(effective[depname])}
    if hot_changed:
        authority['nominal_coverage']={**authority.get('nominal_coverage',{}),'source_identity':identity(effective['accepted_source_program'])}
    if hot_changed or depname in changes:
        authority['source_authority']={n:identity(effective[n]) for n in old.get('source_authority',{})}
    return {**changes,**updates,GROUP:authority}


def _selected_rows(current,name,spans):
    """Existing coordinate pages, including the owner of an interior byte."""
    from . import definition_components as cc
    from . import definition_owned_program as primary
    if name=='source_selections' and primary.present(current):
        chosen={}
        for section,start,end in spans:
            offset=start
            while offset<end:
                k,d,value=primary.at(current,offset)
                chosen[k]=(d,value);offset=d['end']
        return [primary.unit(v) for _,v in sorted(chosen.values(),key=lambda p:p[1][1])],{k:d for k,(d,_) in chosen.items()}
    group=current.manifest['groups'][name]
    if hasattr(current,'logical_claim'):
        if group.get('logical_mode') not in ('site_rows','control_sites'):
            raise ValueError('physical participant requires owned coordinate contributions: '+name)
        chosen={}
        for section,start,end in spans:
            for p in prefixes(start,end):
                for k,d in group['chunks'].prefix_items(f'{section:08x}:'+p):chosen[k]=d
        rows=[]
        for k,d in sorted(chosen.items()):rows.extend(current.record(name,k,descriptor=d))
        return rows,chosen
    if group['kind']=='value':
        value=current._chunk(name,group['object'])
        if value:raise ValueError('selected source family needs keyed admission: '+name)
        return [],{}
    if group['kind']!='paged-list' or 'physical_policy' in group:raise ValueError('selected source coordinate format unknown: '+name)
    size=group.get('page_size',cc.PAGE);descriptors={}
    for section,start,end in spans:
        if section!=0:raise ValueError('selected source section is not canonical')
        for n in range(start//size,(end-1)//size+1):
            k=f'{section:08x}:{n:08x}';d=group['chunks'].get(k)
            if d is not None:descriptors[k]=d
        # A source body may begin before the selected byte interval.
        floor=group['chunks'].index.floor(f'{section:08x}:{start//size:08x}')
        if floor is not None:
            k,d=floor
            if d['start']<=start<d['end']:descriptors[k]=d
    rows=[]
    for k,d in sorted(descriptors.items()):
        values=current._chunk(name,d)
        if 'row_identity' in group:
            rows.extend(cc.control_site_value({**group,'count':d['count']},[(k,values)]))
        else:
            rows.extend(r for _,r in values)
    return rows,descriptors


def _expressions(current,spans):
    from . import definition_components as cc
    from . import definition_owned_program as primary
    name='source_globals/expressions'
    if primary.present(current):
        chosen={}
        for section,start,end in spans:
            offset=start
            while offset<end:
                k,d,value=primary.at(current,offset);chosen[k]=(d,value);offset=d['end']
        return [r for _,v in sorted(chosen.values(),key=lambda p:p[1][1]) for r in v[5]],{k:d for k,(d,_) in chosen.items()}
    group=current.manifest['groups'][name]
    if group['kind']=='value':
        if current._chunk(name,group['object']):raise ValueError('unindexed source expressions')
        return [],{}
    if group['kind']!='ordered-list':raise ValueError('unknown source expression ownership')
    descriptors={};rows=[]
    if group.get('source_site_schema')=='accepted-instruction-source-sites-v1':
        for section,start,end in spans:
            # One exact admitted cell per accepted instruction, including empty
            # lookups. Prefix enumeration never visits unrelated static runs.
            for prefix in prefixes(start,end):
                for k,d in group['chunks'].prefix_items(f'field:{section:08x}:'+prefix):
                    descriptors[k]=d
        for k,d in sorted(descriptors.items()):
            values=current._chunk(name,d)
            if len(values)!=d['count']:raise ValueError('source expression count differs')
            rows.extend(values)
        return rows,descriptors
    for section,start,end in spans:
        for page in range(start//cc.PAGE,(end-1)//cc.PAGE+1):
            for k,d in group['chunks'].prefix_items(f'{section:08x}:{page:08x}:'):descriptors[k]=d
    for k,d in sorted(descriptors.items()):
        values=current._chunk(name,d)
        if len(values)!=d['count']:raise ValueError('source expression count differs')
        rows.extend(r for r in values if any(r.get('source_section_index',0)==s and a<=r.get('source_offset',0)<b for s,a,b in spans))
    return rows,descriptors


def _declarations(current,spans,types):
    group=current.manifest['groups']['source_globals/declarations']
    if not present(group):raise ValueError('selected declarations need primary owner admission')
    selected=set()
    for section,start,end in spans:selected.update(intersect_keys(group['chunks'],section,start,end))
    table=current.manifest['groups']['policy/custom_structs']['chunks']
    for t in types:
        d=table.get(t['name'])
        if d is None:raise ValueError('missing nominal declaration identity')
        prefix=('tn:'+t['name'].encode().hex()+'|') if hasattr(current,'logical_claim') else f"t:{d['ordinal']+1:08x}|"
        selected.update(v.get('alias_of',k) for k,v in group['chunks'].prefix_items(prefix))
    values=[(group['chunks'][k]['ordinal'],k,row(current,'source_declarations',k)) for k in selected]
    rows=[v for _,_,v in sorted(values,key=lambda r:r[:2])]
    if hasattr(current,'logical_claim'):
        from .definition_append_current import native_declaration
        rows=[native_declaration(r,types) for r in rows]
    return rows


class AcceptedPhysicalBinding:
    """One operation's selected canonical input, not a saved native packet."""
    @property
    def preimage(self):
        # Historical inverse probes only need keyed policy/adjacency claims;
        # they must not construct an unused source snapshot. A producer takes
        # ownership once, at the actual native handoff, on this exact root.
        if not getattr(self,'primary',False) or self.before is None:
            raise ValueError('accepted physical preimage has no current typed producer')
        if not hasattr(self,'_preimage'):
            from .definition_physical_participant import AcceptedPhysicalPreimage
            self._preimage=AcceptedPhysicalPreimage(self)
        return self._preimage
    def __init__(self,current,parameters,directory,source,*,origin_revision=None):
        self.origin_revision=origin_revision or current.revision
        from . import definition_policy_records as policies,source_definition_records as sr
        from . import definition_type_scopes as scopes
        from amiga_reversing.disasm import restoration_owner_definitions as owners
        from amiga_reversing.disasm.target_metadata import TargetMetadata,target_metadata_json_payload
        from amiga_reversing.disasm.effective_metadata import reduce_definition_layout_intent
        self.current=current;self.raw=current.raw;self.directory=directory;self.source=source
        if hasattr(current,'logical_claim'):
            from . import definition_physical_participant as participant
            self.projected_claims=lambda c,spans:participant.projected_claims(self,c,spans)
            participant.prepare_input(self,current,parameters,directory,source)
            return
        g=require(current);header=current.manifest['header'];groups=current.manifest['groups']
        from . import definition_owned_program as primary
        if not primary.present(current):raise scopes.WiderAnalysisRequired('source producer coverage requires wider generation')
        if g.get('contextual_inputs') is not False:raise scopes.WiderAnalysisRequired('context-bound source requires its accepted input provider')
        if g.get('unqualified_policy_fields'):raise scopes.WiderAnalysisRequired('unclassified policy family needs wider analysis')
        if 'source_globals/symbol_program' in groups:raise scopes.WiderAnalysisRequired('canonical symbol owner needs its shared source import')
        if header['context'].get('entry_address') is None:raise scopes.WiderAnalysisRequired('data-only owner has no caller closure')
        self.entry=header['context']['entry_address']-header['context']['load_address']
        at=sr.dependency_rows_at(current,0,self.entry)
        import json
        programs=[r for r in at if r['kind']==18]
        if len(programs)!=1:raise scopes.WiderAnalysisRequired('complete accepted caller program absent')
        wrapper=json.loads(programs[0]['semantic_inputs_json']);program=wrapper.get('native',{})
        from .definition_region_storage import binding
        if (wrapper.get('schema')!='accepted-program-definition-v1' or wrapper.get('binding')!=binding(header) or
                wrapper.get('native_sha256')!=dc.sha(dc.canonical(program))):raise ValueError('stale accepted caller program')
        if program.get('complete') is not True:raise scopes.WiderAnalysisRequired('accepted caller closure unknown')
        self.sites={r['offset'] for r in program['code']};self.observed=[];units=[];source_claims={}
        for r in program['code']:
            rows,claims=_selected_rows(current,'source_selections',[(0,r['offset'],r['offset']+r['size'])])
            exact=[u for u in rows if u['source_offset']==r['offset']]
            if len(exact)!=1 or exact[0]['kind']!='instruction' or exact[0]['source_size']!=r['size'] or exact[0]['instruction_definition'].get('target_cpu',0)!=r['target_cpu']:
                raise ValueError('accepted caller source changed')
            units.extend(exact);source_claims.update(claims)
            self.observed.extend(sr.dependency_rows_at(current,0,r['offset']))
        wanted=owner(current,parameters.get('layout_id'))
        if wanted is None:raise ValueError('current physical owner is absent')
        changed_span=(wanted['hunk'],wanted['source_start'],wanted['source_end'])
        self.consumer_sites,self.consumer_claims=consumers(current,[changed_span])
        if not self.consumer_sites<=self.sites:raise scopes.WiderAnalysisRequired('outside reader needs a complete admitted region contribution')
        physical_spans=[changed_span]
        for r in self.observed:
            if r['kind']==10:
                if not r['has_source_root']:raise scopes.WiderAnalysisRequired('unknown affine input')
                physical_spans.extend([(r['target_section'],r['target'],r['target']+1),
                    (r['target_section'],r['target']+r['displacement'],r['target']+r['displacement']+max(1,r['width']))])
            elif r['kind']==2:
                if r.get('target_section',0)==0 and 0<=r.get('target',-1)<len(self.raw):physical_spans.append((0,r['target'],r['target']+1))
        physical_spans=sorted(set(physical_spans));selected_owners={}
        for section,start,end in physical_spans:
            for value in intersect(current,'data_block_layouts',section,start,end):selected_owners[value['layout_id']]=value
        selected_owners[wanted['layout_id']]=wanted
        types={parameters.get('type_id')}
        for value in selected_owners.values():
            types.update((e.get('type_binding') or {}).get('bound_type_id') for e in value['elements'])
        types.discard(None)
        native_types=[]
        for name in sorted(types):
            value=policies.row(current,'custom_structs',name)
            if value is None:raise ValueError('record binding requires an existing current type')
            if scopes.custom_type_references(value):raise scopes.WiderAnalysisRequired('referenced physical type needs wider closure')
            native_types.append(value)
        self.types=native_types
        code_lo=min(self.sites);code_end=max(u['source_offset']+u['source_size'] for u in units)
        selectors=policies.region_selectors(code_lo,code_end,types,[r['target'] for r in self.observed if r['kind']==17])
        self.policy_reads=policies.bind_reads(groups,selectors)
        policy={};fixed={}
        # The schema's fixed family inventory avoids enumerating every routine
        # proof or source record just to find ordinary configuration fields.
        for family in TargetMetadata.__dataclass_fields__:
            name='policy/'+family;group=groups.get(name)
            if family in policies.FAMILIES or family in (*owners.FAMILIES,'data_block_layouts','entry_comments'):continue
            fixed[name]=group
            if group is not None:policy[family]=current.value(name)
        selected_policy=policies.checked_selection(current,self.policy_reads)
        for family in policies.FAMILIES:policy[family]=selected_policy[family]
        self.strict=fixed
        policy['custom_structs']=native_types
        policy['data_block_layouts']=list(selected_owners.values());policy['seeded_entities']=[]
        seed_values={}
        for section,start,end in physical_spans:
            for value in intersect(current,'seeded_entities',section,start,end):seed_values[key('seeded_entities',value)]=value
        policy['seeded_entities']=[seed_values[k] for k in sorted(seed_values)]
        for family in owners.FAMILIES:
            if family=='seeded_entities':continue
            group=groups['policy/'+family]
            if group['kind']!='value':raise scopes.WiderAnalysisRequired('nonlocal physical projection input needs wider analysis: '+family)
            value=current._chunk('policy/'+family,group['object'])
            if value not in (None,[]):raise scopes.WiderAnalysisRequired('nonlocal physical projection input needs wider analysis: '+family)
            self.strict['policy/'+family]=group
            policy[family]=value
        scope_spans=sorted(set([(0,code_lo,code_end),*physical_spans,*[extent('data_block_layouts',o) for o in selected_owners.values()]]))
        self.claims=claim(current,scope_spans,[],owner_ids=selected_owners)
        independent={f:[] for f in owners.FAMILIES};seen=set()
        for d in self.claims['independent'].values():
            if d['sha256'] in seen:continue
            seen.add(d['sha256']);values=current._chunk(GROUP,d)
            independent[d['family']].append((d['ordinal'],values[0][1]))
        independent={f:[r for _,r in sorted(values)] for f,values in independent.items()}
        if any(independent[f] for f in owners.FAMILIES if f!='seeded_entities'):
            raise scopes.WiderAnalysisRequired('unbounded independent physical input')
        policy['entry_comments']=[]
        baseline_model=TargetMetadata.from_dict(policy)
        independent_model=TargetMetadata.from_dict({**policy,**independent})
        after=reduce_definition_layout_intent(directory,baseline_model,'target.data_block.element.set',parameters,
            binary_source=source,intent_identity='current_definition:'+current.revision,
            independent_fields={f:getattr(independent_model,f) for f in owners.FAMILIES})
        wire=target_metadata_json_payload(after);normalized=target_metadata_json_payload(baseline_model)
        owners._known_columns(policy,normalized);owners._known_owner_columns(policy,normalized)
        if any(normalized.get(k)!=wire.get(k) for k in normalized.keys()|wire.keys() if k not in (*owners.FAMILIES,'data_block_layouts')):
            raise scopes.WiderAnalysisRequired('physical reducer changed an outside definition family')
        candidate_policy={**policy,**__import__('json').loads(dc.canonical({k:wire[k] for k in (*owners.FAMILIES,'data_block_layouts')}))}
        if any(candidate_policy[f]!=policy[f] and (candidate_policy[f] or policy[f]) for f in owners.FAMILIES if f!='seeded_entities'):
            raise scopes.WiderAnalysisRequired('non-scalar physical projection needs wider publication')
        owners.check_scope({**header,'policy':candidate_policy,'definitions':{'spans':[{'section_index':0,'offset':u['source_offset'],'size':u['source_size']} for u in units]}},source=source)
        source_spans=sorted(set([*scope_spans,*(extent('data_block_layouts',o) for o in selected_owners.values())]))
        selections,selection_claims=_selected_rows(current,'source_selections',source_spans);source_claims.update(selection_claims)
        # Deduplicate page overlap without copying source records.
        by_site={u['source_offset']:u for u in selections}
        selections=[by_site[k] for k in sorted(by_site)]
        from .definition_owned_program import GROUP as source_group,present as owned_source
        defs={};self.page_claims={source_group if owned_source(current) else 'source_selections':source_claims}
        for family in ('facts','spans','labels','label_requests'):
            rows,claims_=_selected_rows(current,'definitions/'+family,source_spans)
            if family in ('facts','spans'):rows=[r for r in rows if r['offset'] in self.sites]
            defs[family]=rows;self.page_claims['definitions/'+family]=claims_
        globals_={'schema':current.value('source_globals/schema')}
        globals_['labels'],self.page_claims['source_globals/labels']=_selected_rows(current,'source_globals/labels',source_spans)
        globals_['expressions'],self.expression_claims=_expressions(current,source_spans)
        globals_['declarations']=_declarations(current,source_spans,native_types)
        alias_group=groups['source_globals/runtime_aliases']
        if alias_group['kind']!='value' or current._chunk('source_globals/runtime_aliases',alias_group['object'])!=[]:
            raise scopes.WiderAnalysisRequired('runtime alias producer needs wider ownership')
        self.strict['source_globals/runtime_aliases']=alias_group
        globals_['runtime_aliases']=[]
        provenance=current._chunk('source_dependencies',groups['source_dependencies']['object'])
        independent_input={'schema':SCHEMA,'input':header['input'],'backend_sha256':header['backend_sha256'],'independent':independent}
        self.before={**header,'policy':policy,'definitions':defs,'source_selections':selections,'source_globals':globals_,
            'source_dependencies':{**provenance,'rows':self.observed},GROUP:independent_input,
            'source_presentation':current.value('source_presentation'),'revision':current.revision}
        self.candidate={**self.before,'policy':candidate_policy}
        self.changed_span=changed_span
        affected=[changed_span]
        for family in FAMILIES:
            left={key(family,r):r for r in policy[family]};right={key(family,r):r for r in candidate_policy[family]}
            for k in left.keys()|right.keys():
                if left.get(k)==right.get(k):continue
                for r in (left.get(k),right.get(k)):
                    if r is not None and (span:=extent(family,r)) is not None:affected.append(span)
        self.affected_spans=sorted(set(affected))
        self.consumer_sites,self.consumer_claims=consumers(current,self.affected_spans)
        if not self.consumer_sites<=self.sites:raise scopes.WiderAnalysisRequired('projected owner delta reaches an outside reader')
        names=set(__import__('amiga_reversing.disasm.restoration_owner_composition',fromlist=['_namespace'])._namespace(self.before))
        self.claims=claim(current,scope_spans,names,owner_ids=selected_owners)
        check(current,self.claims)

    def require(self,before,candidate):
        if getattr(self,'primary',False):
            from .definition_physical_participant import require_input
            return require_input(self,before,candidate)
        from . import definition_policy_records as policies
        if before is not self.before or candidate is not self.candidate:raise ValueError('selected physical input lifetime/subject changed')
        check(self.current,self.claims);policies.check_reads(self.current,self.policy_reads)
        if consumers(self.current,self.affected_spans)!=(self.consumer_sites,self.consumer_claims):raise ValueError('physical consumer closure changed')

    def resolve_output(self,value):
        from .definition_type_scopes import canonical_layout_declarations
        value['globals']['declarations']=[*(r for r in value['globals']['declarations'] if not r.get('nominal_type_plus_one')),
            *canonical_layout_declarations(self.current,[r for r in value['globals']['declarations'] if r.get('nominal_type_plus_one')],self.types)]
        return value

    def require_namespace(self,document):
        if getattr(self,'primary',False):
            from .definition_physical_participant import namespace
            return namespace(self,document)
        from amiga_reversing.disasm.restoration_owner_composition import _namespace
        for name,meaning in _namespace(document).items():
            if name not in self.claims['namespace']:
                # A newly emitted native definition needs a complete negative
                # lookup at the original admitted root and again at publish.
                self.claims['namespace'][name]=dict(require(self.current)['chunks'].prefix_items('n:'+_hex(name)+'|'))
            entries=self.claims['namespace'][name]
            if any(self.current._chunk(GROUP,d)[1]!=list(meaning) for d in entries.values()):
                raise ValueError('native namespace meaning differs from accepted definition')


def _replace_pages(current,name,before,after):
    """Replace same-coordinate native contributions on the existing page root."""
    from . import definition_components as cc
    group=current.manifest['groups'][name]
    if group['kind']=='value':
        if before==after:return group
        raise ValueError('changed source family lacks coordinate admission')
    if group['kind']!='paged-list' or group.get('row_identity'):
        raise ValueError('selected output needs its admitted coordinate codec')
    def coordinate(r):return cc._partition_key(r,group['path'])
    a={coordinate(r):r for r in before};b={coordinate(r):r for r in after}
    if len(a)!=len(before) or len(b)!=len(after):raise ValueError('ambiguous source-site output')
    if a.keys()!=b.keys():
        from .definition_type_scopes import WiderAnalysisRequired
        raise WiderAnalysisRequired('body topology needs wider complete output publication')
    updates={};size=group.get('page_size',cc.PAGE)
    for point in a:
        if a[point]==b[point]:continue
        k=f'{point[0]:08x}:{point[1]//size:08x}';d=group['chunks'].get(k)
        if d is None:raise ValueError('missing old source contribution')
        rows=current._chunk(name,d);values=[];found=False
        for ordinal,r in rows:
            if coordinate(r)==point:
                if r!=a[point]:raise ValueError('source contribution preimage changed')
                r=b[point];found=True
            values.append([ordinal,r])
        if not found:raise ValueError('source output has no old producer')
        updates[k]={**d,**cc._put(current.store.root,values)}
    return {**group,'chunks':group['chunks'].changed(updates)}


def semantic_binding(groups,fields):
    return {name:identity(groups[name]) if name in groups else None for name in ('policy/'+f for f in fields) if name!='policy/entry_comments'}


def dependency_binding_current(current,header):
    """Current meaning of the complete saved policy read-set, never refresh it."""
    stamp=header.get('physical_policy_binding')
    if stamp is None:return None
    authority=require(current)
    return (stamp.get('schema')==SCHEMA and stamp.get('fields')==authority['policy_fields'] and
            stamp.get('roots')==semantic_binding(current.manifest['groups'],authority['policy_fields']))


def project_dependency_header(current,document):
    """Cold legacy meaning, only when the recorded keyed binding is current."""
    header=document.get('source_dependencies',{})
    stamp=header.get('physical_policy_binding')
    if stamp is None:return
    if not dependency_binding_current(current,header):
        document['source_dependencies']={**header,'policy_sha256':None,'observed_inputs_unavailable':True}
        return
    document['source_dependencies']={k:v for k,v in header.items() if k!='physical_policy_binding'}
    document['source_dependencies']['policy_sha256']=dc.sha(dc.canonical({k:v for k,v in document['policy'].items() if k!='entry_comments'}))


def _prepare_binding(inputs,updated,objects,comments):
    from . import definition_components as cc,definition_region_storage as regions,definition_type_scopes as scopes
    from . import definition_policy_records as policies
    from .definition_resources import current as resource_frame
    base=inputs.current;before=inputs.before;groups=base.manifest['groups'];changes={}
    for family in FAMILIES:
        left=before['policy'][family];right=updated['policy'][family]
        if left!=right:changes['policy/'+family]=replace(base,family,left,right)
    from amiga_reversing.disasm.restoration_owner_definitions import FAMILIES as projected_families
    for family in projected_families:
        if family in FAMILIES:continue
        left=before['policy'][family];right=updated['policy'][family]
        if left!=right:
            if left not in (None,[]) or right not in (None,[]):raise ValueError('unowned nonlocal projection output')
            changes['policy/'+family]=cc._group(base.store.root,['policy',family],right)
    from . import definition_owned_program as primary
    if primary.present(base):
        hot,expected=primary.replace(base,{u['source_offset']:u for u in updated['source_selections']},
            before['source_globals']['expressions'],updated['source_globals']['expressions'])
        changes[primary.GROUP]=hot
    else:
        raise scopes.WiderAnalysisRequired('complete owned source cells require explicit admission')
    for name,left,right in (
        ('source_globals/labels',before['source_globals']['labels'],updated['source_globals']['labels']),
        ('definitions/labels',before['definitions']['labels'],updated['definitions']['labels'])):
        g=_replace_pages(base,name,left,right)
        if g!=groups[name]:changes[name]=g
    # A binding changes names/uses/data, never the accepted code/fact producer.
    for family in ('facts','spans','label_requests'):
        if updated['definitions'][family]!=before['definitions'][family]:raise ValueError('binding changed an unowned control contribution')
    work=scopes._Work()
    if before['source_globals']['declarations']!=updated['source_globals']['declarations']:
        changes['source_globals/declarations']=replace(base,'source_declarations',before['source_globals']['declarations'],updated['source_globals']['declarations'])
    from .source_definition_records import dependency_rows_at
    depname=primary.PROOFS;old=groups[depname]
    if old.get('schema')!='accepted-source-sites-v1':raise scopes.WiderAnalysisRequired('native source-site inputs need explicit admission')
    from .definition_owned_program import observations,key as site_key
    by_site={s:[] for s in inputs.sites}
    for r in updated['source_dependencies']['rows']:by_site[r['consumer']].append(r)
    delta={}
    for site,rows in by_site.items():
        k=site_key(0,site);d=old['chunks'].get(k)
        if d is None:raise ValueError('native source-site presence was withdrawn')
        prior=observations(base,d,name=depname,group=old)
        if sorted(map(dc.canonical,prior))!=sorted(map(dc.canonical,rows)):
            delta[k]={**d,**cc._put(base.store.root,[0,site,True,rows])}
    changes[depname]={**old,'chunks':old['chunks'].changed(delta)}
    # Re-derive just the owned proof roots through the shared proof producer.
    types,routines,owned,proof_work=scopes.capture_owned_binding(base,before,updated,base.raw)
    effective=groups.proposed(changes)
    dependency=scopes.dependencies(effective)
    for name,r in types.items():
        r=policies.bind_proof(r,effective)
        r={**r,'dependencies':policies.proof_dependencies(r,dependency),
           'incoming_type_dependencies':scopes.incoming_type_dependencies(effective,name)}
        changes[scopes.PREFIX+name]=cc._group(base.store.root,['source_type_inputs',name],r)
    for name,r in routines.items():
        r=policies.bind_proof(r,effective)
        changes[scopes.ROUTINES+name]=cc._group(base.store.root,['source_routine_boundaries',name],{**r,'dependencies':policies.proof_dependencies(r,dependency)})
    effective=effective.proposed(changes)
    # Bind the native/namespace delta to the same primary relation; no full
    # policy fingerprint, producer replay or post-save index repair.
    old_authority=require(base)
    authority={**old_authority,'projection':{f:identity(effective['policy/'+f]) for f in old_authority['projection']}}
    # Let the common source-delta reconciler withdraw/rejoin producer claims.
    source_changes={n:g for n,g in changes.items() if n in NAME_SOURCES or n==depname}
    source_authority=reconcile_changes(base,source_changes,())
    if GROUP in source_authority:
        authority.update({k:source_authority[GROUP][k] for k in ('chunks','namespace_sources','dependency_source')})
        changes.update({n:g for n,g in source_authority.items() if n!=GROUP})
    authority['source_authority']={n:identity(effective[n]) for n in (primary.GROUP,primary.PROOFS)}
    changes[GROUP]=authority
    effective=effective.proposed(changes)
    original=base._chunk('source_dependencies',groups['source_dependencies']['object'])
    header={**original,'policy_sha256':None,'physical_policy_binding':{'schema':SCHEMA,
        'fields':old_authority['policy_fields'],'roots':semantic_binding(effective,old_authority['policy_fields'])}}
    changes['source_dependencies']=cc._group(base.store.root,['source_dependencies'],header)
    if comments:
        from .definition_comment_edit import set_comment
        rows=copy.deepcopy(base._borrow_value('policy/entry_comments'))
        for offset,text in comments:
            units,_=_selected_rows(base,'source_selections',[(0,offset,offset+1)])
            if not any(u['source_offset']==offset for u in units):raise ValueError('comment source boundary changed')
            set_comment(rows,offset,text)
        changes['policy/entry_comments']=cc._group(base.store.root,['policy','entry_comments'],rows)
    objects.publication_frame=resource_frame()
    def guard(original,live):
        try:
            check(live,inputs.claims);policies.check_reads(live,inputs.policy_reads)
            if consumers(live,inputs.affected_spans)!=(inputs.consumer_sites,inputs.consumer_claims):raise ValueError('native consumer closure changed')
            for name,claims in inputs.page_claims.items():
                g=live.manifest['groups'][name]
                if any(g['chunks'].get(k)!=d for k,d in claims.items()):raise ValueError('accepted source contribution changed')
            g=live.manifest['groups'][primary.GROUP]
            if any(g['chunks'].get(k)!=d for k,d in inputs.expression_claims.items()):raise ValueError('accepted expression contribution changed')
        except ValueError as error:raise cc.DefinitionDependencyConflict(['physical policy/source read set: '+str(error)]) from error
    guard.publication_inputs=(inputs.claims,inputs.policy_reads,inputs.consumer_claims,inputs.page_claims,inputs.expression_claims)
    prepared=cc.ScopedComponentUpdate(base,changes,inputs.strict,objects=objects,
        inventory_ignored={'policy/entry_comments','review_notes'},reconcile=guard)
    return prepared,proof_work


def save(current,directory,source,intents,comments,pending):
    """The existing normal binding transaction, using its primary keyed input."""
    import contextlib,time
    from . import definition_components as cc,definition_checkpoint as checkpoint
    from .definition_type_scopes import WiderAnalysisRequired
    if len(intents)!=1 or intents[0][0]!='target.data_block.element.set':raise WiderAnalysisRequired('not one physical binding definition')
    if current.manifest['groups'].get(GROUP,{}).get('owner_policy_schema')!=SCHEMA:
        raise WiderAnalysisRequired('physical authority needs explicit admission or wider generation')
    started=time.perf_counter()
    if hasattr(current,'logical_claim'):
        from .definition_physical_participant import prepare_result
        inputs=AcceptedPhysicalBinding(current,intents[0][1],directory,source)
        try:artifact,captured,_=checkpoint.reconcile_artifact(inputs.candidate,current.original,accepted_preimage=inputs.before,accepted_inputs=inputs)
        except WiderAnalysisRequired as refusal:
            # An admitted participant may not conceal incomplete output by
            # replaying its owner. Keep the old accepted root and report the
            # missing ownership; a broader producer must own it explicitly.
            raise ValueError('accepted physical producer output is incomplete: '+str(refusal)) from refusal
        with contextlib.closing(artifact):profile=dict(artifact._definition_profile)
        batch,work=prepare_result(inputs,captured['accepted_program_replacement'],comments)
        del captured
        if comments:raise WiderAnalysisRequired('physical annotation contribution not admitted')
        try:changed=current.publish_batch(batch)
        except BaseException:
            propagation=getattr(batch.native_results[0],'propagation',None)
            if propagation is not None:pending['reconciliation']={**profile,'array_frontier_reconciliation':propagation}
            raise
        propagation=getattr(batch.native_results[0],'propagation',None)
        if propagation is not None:
            profile['array_frontier_reconciliation']=propagation
            changed.commit_profile['semantic_analysis_runs']=1+propagation['native_paired_runs']
        profile['ordinary_work']={**work,'materialized_definition_rows':work['materialized_definition_rows'],'accepted_cfg_input_instructions':len(inputs.sites)}
        profile['subject_accepted_instructions']=len(inputs.sites)
        pending.update(outcome='accepted',result_revision=changed.revision,reconciled_components=len(batch.native_results),reconciliation=profile,seconds=time.perf_counter()-started)
        changed.intent_details=[]
        return changed
    with cc.object_access(current.store.root) as objects:
        try:inputs=AcceptedPhysicalBinding(current,intents[0][1],directory,source)
        except ValueError as error:
            # Shape/closure refusals are explicit; authenticated corruption,
            # owner/input mismatch and stale bytes must not become fallback.
            if 'needs checked admission' in str(error) or 'needs primary owner admission' in str(error):raise WiderAnalysisRequired(str(error)) from error
            raise
        artifact,captured,_=checkpoint.reconcile_artifact(inputs.candidate,current.original,
            accepted_preimage=inputs.before,accepted_inputs=inputs)
        with contextlib.closing(artifact):
            updated=captured['accepted_program_replacement'];profile=dict(artifact._definition_profile)
        preparing=time.perf_counter();prepared,proof_work=_prepare_binding(inputs,updated,objects,comments)
        profile['owned_proof_replacement']={**proof_work,'prepare_seconds':time.perf_counter()-preparing}
        profile['ordinary_work']={'whole_owner_document_materialized':False,'accepted_cfg_input_instructions':len(inputs.sites),
            'materialized_definition_rows':sum(map(len,inputs.before['definitions'].values())),
            'scope':'keyed physical owner/policy/namespace and native accepted source sites'}
        profile['selected_nodes']=len(inputs.sites)
        profile['subject_accepted_instructions']=current.manifest['groups']['definitions/spans']['count']
        pending.update(reconciliation=profile,scope=profile['scope'])
        try:changed=prepared.commit()
        except cc.DefinitionDependencyConflict:
            # Preserve the original native result. The established independent
            # owner composer is the wider reconciliation, never a solver retry.
            if comments:raise
            from amiga_reversing.disasm.restoration_owner_composition import compose
            manifest,_=prepared.stage(current)
            proposed=current._successor(manifest)
            live=current.store.open_current(current.original,revision=current.store.resolve_head())
            merged,composition=compose(current.document(),proposed.document(),live.document(),directory,source)
            from . import definition_owned_program as primary
            # Composition has checked both actual producer outputs and their
            # disjoint deltas. Re-capture the composed accepted program through
            # the common native body validator; this is explicit wider work,
            # not an invented empty body or a solver retry.
            bodies=primary.owned_body_proof(merged)
            changed=live.prepare_update(merged,ignore_groups={'policy/entry_comments','review_notes'},objects=objects,owned_bodies=bodies).commit()
            changed.commit_profile.update(effective_parent_revision=live.revision,dependency_composition=composition)
            profile.pop('selected_nodes',None)
            profile['ordinary_work'].update(whole_owner_document_materialized=True,scope='explicit wider independent-owner reconciliation')
        pending.update(outcome='accepted',result_revision=changed.revision,reconciled_components=changed.commit_profile['reconciled_components'],
            reconciliation=profile,seconds=time.perf_counter()-started)
        changed.intent_details=[]
        return changed
