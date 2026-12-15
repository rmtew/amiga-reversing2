"""Primary keyed policy definitions on the existing authenticated owner index.

Aliases belong to the same immutable group/root and reference one row object.
They are checked against that row, never a secondary semantic database. Full
policy lists are cold native/interchange projections; selected readers bind
positive and absent keys at the owning root.
"""
import copy
import json
from collections import ChainMap
from . import definition_checkpoint as dc
from amiga_reversing.disasm.behaviour_validation import LoadedSource

LOADED_SOURCE=LoadedSource(__file__)
SCHEMA='accepted-policy-records-v1'
BINDING='source-policy-primary-v1'
FAMILIES=frozenset(('custom_structs','entry_register_seeds','function_summaries','seeded_code_entrypoints'))


def _auth():
    from .definition_resources import current
    frame=current()
    if frame is None:LOADED_SOURCE.require_current()
    else:frame.read(LOADED_SOURCE.path,sha256=LOADED_SOURCE.sha256,category='tool-source')


def type_names(value):
    """Typed schema fields, never a search for matching source spelling."""
    if isinstance(value,dict):
        result=set()
        for key,item in value.items():
            if key in {'struct_name','pointer_struct','struct','bound_type_id'} and isinstance(item,str):result.add(item)
            else:result.update(type_names(item))
        return result
    if isinstance(value,(list,tuple)):return set().union(*(type_names(row) for row in value))
    return set()


def keys(family,row,ordinal,*,typed_consumers=False):
    if family=='custom_structs':
        from amiga_reversing.disasm.target_metadata import custom_type_references
        key=row['name'];aliases=['ref:'+name+':'+key for name in custom_type_references(row)]
    elif family=='entry_register_seeds':
        key=f"{row.get('hunk') or 0:08x}:{row['entry_offset']:08x}:{row['register']}"
        aliases=['type:'+row['struct_name']+':'+key] if row.get('struct_name') else []
    elif family=='function_summaries':
        key='id:'+row['function_summary_id'];kind=row['callable_kind']
        offset=row['entry_offset'] if kind=='direct' else row['call_site'] if kind=='import' else row['table_offset']
        aliases=[f"{kind}:{row.get('hunk') or 0:08x}:{offset:08x}:"+row['function_summary_id']]
        if typed_consumers:aliases.extend('type:'+name+':'+key for name in sorted(type_names(row)))
    else:
        key=f"{row.get('hunk') or 0:08x}:{row['addr']:08x}:{ordinal:08x}";aliases=[]
    return key,aliases


def entry(family,row,ordinal,put,*,typed_consumers=False):
    key,aliases=keys(family,row,ordinal,typed_consumers=typed_consumers)
    payload=[[ordinal,row]] if family in ('custom_structs','seeded_code_entrypoints') else [row]
    descriptor={**put(payload),'ordinal':ordinal,'count':1}
    if family=='custom_structs':
        from amiga_reversing.disasm.target_metadata import custom_type_references
        descriptor['references']=custom_type_references(row)
        descriptor['meaning_sha256']=meaning(row)
    elif family=='entry_register_seeds':
        from amiga_reversing.disasm.manual_action_catalog import target_catalog_manual_payload
        _,payload=target_catalog_manual_payload('target.code.register_seed.add',{'hunk':row.get('hunk') or 0,
            'addr':row['entry_offset'],'register':row['register'],'struct_name':row.get('struct_name') or 'unknown'})
        descriptor.update(start=row['entry_offset'],end=row['entry_offset']+1,types=[row['struct_name']] if row.get('struct_name') else [],
            bucket=key,assertion_id=payload['register_seed']['register_seed_id'])
        aliases.append('id:'+descriptor['assertion_id'])
    return key,aliases,descriptor


def layout(path,rows,put):
    family=path[1];chunks={}
    for ordinal,row in enumerate(rows):
        key,aliases,descriptor=entry(family,row,ordinal,put)
        if key in chunks:raise ValueError('duplicate primary policy identity')
        chunks[key]=descriptor
        for alias in aliases:
            if alias in chunks:raise ValueError('duplicate primary policy route')
            chunks[alias]={**descriptor,'count':0,'alias_of':key}
    return {'path':path,'kind':'paged-list','scope_keys':{'custom_structs':'name','entry_register_seeds':'register-seed',
        'function_summaries':'callable','seeded_code_entrypoints':'code-entry'}[family],
        'policy_records':SCHEMA,'count':len(rows),'next_ordinal':len(rows),'chunks':chunks}


def present(group):return group is not None and group.get('policy_records')==SCHEMA


def identity(group):
    from .definition_group_index import MetadataMap
    if not present(group) or not isinstance(group['chunks'],MetadataMap):raise ValueError('primary policy needs indexed admission')
    return {'schema':SCHEMA,'count':group['count'],'index':group['chunks'].descriptor,'next_ordinal':group['next_ordinal']}


class AcceptedPolicyInputs:
    """Exact-root selected policy handoff owned by one affected generation.

    The selector union is fixed before discovery. One authenticated range walk
    discovers complete positive/negative sets; primary aliases borrow those
    headers and values. Values never authorize another owner, root or frame.
    Rebase creates another handoff; late byte integrity remains independent.
    """
    def __init__(self,current,selectors,*,update=None,before=None):
        from . import definition_resources as resources
        from .definition_append_current import rk
        if (set(selectors)!=FAMILIES or any(set(v)!={'keys','prefixes'} or
                any(not isinstance(v[k],(list,tuple)) or any(not isinstance(x,str) for x in v[k]) for k in ('keys','prefixes'))
                for v in selectors.values())):raise ValueError('incomplete selected policy families')
        self.current=current;self.tree=current.tree;self.binding=current.root_binding
        self.owner=current.owner;self.frame=resources.current()
        self.selectors=resources.freeze(selectors);self.descriptors={};self.values={}
        self.groups={family:current.manifest['groups'].get('policy/'+family) for family in FAMILIES}
        prefixes=[rk(current.owner,'policy/'+f,p) for f,v in selectors.items() for p in v['prefixes']]
        if update is not None:update.require(current.store,current.tree)
        self.ranges=(update.ranges(prefixes,None if before is None else before.ranges,closed=True) if update is not None else current.access.ranges(prefixes)) if prefixes else None
        points=[rk(current.owner,'policy/'+f,k) for f,v in selectors.items() for k in v['keys']]
        if update is None:current.access.prime(points)
        self.points=update.points(points,None if before is None else before.points) if update is not None else current.access
        self.work={'headers':0,'primary_values':0,'prefixes':len(prefixes),'keys':len(points)}
        # Resolve every claimed header, then acquire otherwise unselected alias
        # owners together. No family enumeration or second payload authority.
        for family,selection in selectors.items():
            for key in selection['keys']:self.descriptor(family,key)
            for prefix in selection['prefixes']:
                for key,_ in self.items(family,prefix):pass
        owners={}
        for (family,key),d in list(self.descriptors.items()):
            if d is not None and (family,d.get('alias_of',key)) not in self.descriptors:
                owners[family,d.get('alias_of',key)]=rk(current.owner,'policy/'+family,d.get('alias_of',key))
        if update is None:current.access.prime(owners.values())
        selected=update.points(owners.values()) if update is not None else current.access
        for (family,key),full in owners.items():self._descriptor(family,key,full,selected)
        self.frame.policy_inputs.append(self)
    def close(self):
        self.current=self.tree=self.binding=self.frame=None
        self.points=self.ranges=self.selectors=None
        self.groups.clear();self.descriptors.clear();self.values.clear()
    def require(self,current):
        from . import definition_resources as resources
        if (self.frame is None or current is None or current is not self.current or current.tree is not self.tree or
                current.root_binding!=self.binding or current.owner!=self.owner or resources.current() is not self.frame):
            raise ValueError('selected policy owner/root/lifetime differs')
    def _descriptor(self,family,key,full,selection):
        self.require(self.current);token=(family,key)
        if token not in self.descriptors:
            group=self.groups[family]
            if not present(group):self.descriptors[token]=None;return None
            header=self.current.access.metadata(self.tree,full,selection=selection)
            self.descriptors[token]=None if header is None else group['chunks'].selected_descriptor(key,header,selection)
            self.work['headers']+=1
        return self.descriptors[token]
    def descriptor(self,family,key):
        self.require(self.current)
        if (family,key) in self.descriptors:return self.descriptors[family,key]
        from .definition_append_current import rk
        selection=self.selectors[family]
        if key in selection['keys']:frontier=self.points
        elif any(key.startswith(p) for p in selection['prefixes']):frontier=self.ranges
        else:raise ValueError('unowned selected policy key')
        return self._descriptor(family,key,rk(self.owner,'policy/'+family,key),frontier)
    def items(self,family,prefix):
        self.require(self.current)
        if prefix not in self.selectors[family]['prefixes']:raise ValueError('unowned selected policy prefix')
        from .definition_append_current import rk
        stem=rk(self.owner,'policy/'+family,'')
        return [(full[len(stem):],self._descriptor(family,full[len(stem):],full,self.ranges))
                for full,_ in self.ranges.items(self.current.store,self.tree,stem+prefix)]
    def row(self,family,key):
        return row(self.current,family,key,inputs=self)
    def coordinate_rows(self,family,start,end,*,hunk=0):
        self.require(self.current)
        if self.groups[family].get('scope_keys')!='register-seed':raise ValueError('routine input cells need admission')
        return [row for prefix in interval_prefixes(start,end) for row in self.selected(family,f'{hunk:08x}:'+prefix)]
    def selected(self,family,prefix):
        return [self.row(family,key) for key,d in sorted(self.items(family,prefix),key=lambda pair:(pair[1]['ordinal'],pair[0]))]


def require_primary_route(descriptor,owner,primary):
    """A route borrows one primary's meaning; it never owns another value."""
    if owner is None or 'alias_of' in owner or descriptor is None or (
            descriptor.get('alias_of',primary)!=primary or
            {k:v for k,v in descriptor.items() if k not in ('count','alias_of')}!=
            {k:v for k,v in owner.items() if k!='count'} or
            ('alias_of' in descriptor and descriptor.get('count')!=0)):
        raise ValueError('policy route does not identify its primary row')


def row(current,family,key,*,group=None,fresh=False,inputs=None):
    _auth();name='policy/'+family
    if group is None:group=current.manifest['groups'][name]
    if not present(group):raise ValueError('primary policy requires explicit admission')
    if inputs is not None:inputs.require(current)
    descriptor=group['chunks'].get(key) if inputs is None else inputs.descriptor(family,key)
    if descriptor is None:return None
    primary=descriptor.get('alias_of',key);owner=group['chunks'].get(primary) if inputs is None else inputs.descriptor(family,primary)
    require_primary_route(descriptor,owner,primary)
    if hasattr(current,'logical_claim'):
        if inputs is not None and (family,primary) in inputs.values:value=inputs.values[family,primary]
        else:
            value=current.record(name,primary,descriptor=owner)
            if inputs is not None:
                from .definition_resources import freeze
                value=freeze(value);inputs.values[family,primary]=value;inputs.work['primary_values']+=1
        actual,aliases,_=entry(family,value,owner['ordinal'],lambda _: {},typed_consumers=True)
        if actual!=primary or key not in (primary,*aliases):raise ValueError('logical policy alias owner differs')
        return value
    if fresh:
        from .definition_components import _read
        values=_read(current.store.root,owner)
    else:values=current._chunk(name,owner)
    if family in ('custom_structs','seeded_code_entrypoints'):
        if len(values)!=1 or values[0][0]!=owner['ordinal']:raise ValueError('primary policy ordinal differs')
        value=values[0][1]
    else:
        if len(values)!=1:raise ValueError('primary policy row count differs')
        value=values[0]
    actual,aliases,expected=entry(family,value,owner['ordinal'],lambda _: {k:owner[k] for k in ('sha256','size')})
    if family=='custom_structs' and owner.get('references')!=expected['references']:
        raise ValueError('type reference index differs from its current declaration')
    if owner!=expected:raise ValueError('primary policy metadata differs from its row')
    if actual!=primary or key not in (primary,*aliases):raise ValueError('policy key/row identity differs')
    if any(group['chunks'].get(alias)!={**owner,'count':0,'alias_of':primary} for alias in aliases):
        raise ValueError('policy alias omitted or mismatched')
    return value


def selected(current,family,prefix):
    _auth();group=current.manifest['groups'].get('policy/'+family)
    if not present(group):raise ValueError('selected policy needs explicit admission')
    chunks=group['chunks']
    if hasattr(chunks,'prefix_items'):items=chunks.prefix_items(prefix)
    else:
        from .definition_components import LEGACY_SCHEMA
        if current.manifest.get('schema')!=LEGACY_SCHEMA:raise ValueError('primary policy needs indexed admission')
        # Historical inline metadata is read-only migration input. Its known
        # full traversal is never a bounded current-operation permission.
        items=((k,d) for k,d in sorted(chunks.items()) if k.startswith(prefix))
    found=[(descriptor['ordinal'],key,row(current,family,key)) for key,descriptor in items]
    return [value for _,_,value in sorted(found,key=lambda r:r[:2])]


def full(current,name,group,*,fresh=False):
    if hasattr(current,'logical_claim'):return current.value(name)
    family=group['path'][1];result=[];seen=set();prior=-1
    primary=sorted((d['ordinal'],k) for k,d in group['chunks'].items() if 'alias_of' not in d)
    for ordinal,key in primary:
        if ordinal<=prior or (family=='custom_structs' and ordinal!=len(result)):
            raise ValueError('incomplete/ambiguous primary policy rank')
        value=row(current,family,key,group=group,fresh=fresh)
        if value is None:raise ValueError('incomplete primary policy row')
        _,aliases,_=entry(family,value,ordinal,lambda _: {})
        seen.update((key,*aliases));result.append(value);prior=ordinal
    if len(result)!=group['count'] or seen!=set(group['chunks']) or group['next_ordinal']<=prior:
        raise ValueError('unowned primary policy records')
    return result


def prepare_replace(current,family,rows,before):
    """Replace an exact selected set without reordering untouched definitions."""
    from .definition_mutation_batch import Payloads,GroupMutation
    payloads=Payloads(current)
    group=current.manifest['groups']['policy/'+family]
    if not present(group):raise ValueError('prepared policy needs keyed admission')
    old={keys(family,r,0)[0]:r for r in before};new={keys(family,r,0)[0]:r for r in rows}
    updates={};removed=set();next_rank=group['next_ordinal']
    for key in old.keys()|new.keys():
        if key in old:
            descriptor=group['chunks'].get(key)
            if descriptor is None or row(current,family,key)!=old[key]:raise ValueError('primary replacement base changed')
            _,aliases,_=entry(family,old[key],descriptor['ordinal'],lambda _: {},typed_consumers=hasattr(current,'logical_claim'))
            removed.update((key,*aliases));rank=descriptor['ordinal']
        else:
            if group['chunks'].get(key) is not None:raise ValueError('primary policy definition collision: '+key)
            rank=next_rank;next_rank+=1
        if key in new:
            primary,aliases,descriptor=entry(family,new[key],rank,payloads,typed_consumers=hasattr(current,'logical_claim'))
            if any(group['chunks'].get(alias) is not None and alias not in removed for alias in aliases):
                raise ValueError('primary policy alias collision')
            updates[primary]=descriptor
            updates.update({alias:{**descriptor,'count':0,'alias_of':primary} for alias in aliases})
    touched=removed|updates.keys()
    expected={key:group['chunks'].get(key) for key in touched}
    records={key:{'before':old.get(key),'after':new.get(key)} for key in old.keys()|new.keys()}
    header={k:v for k,v in group.items() if k!='chunks'}
    header.update(count=group['count']+len(new)-len(old),next_ordinal=next_rank)
    return GroupMutation.prepare(current,'policy/'+family,header,updates,removed-updates.keys(),expected,records,payloads)


def replace(current,family,rows,before):
    if not present(current.manifest['groups']['policy/'+family]):
        from . import definition_components as cc
        return cc._group(current.store.root,['policy',family],rows)
    return prepare_replace(current,family,rows,before).materialize(current)


def bind_header(header,groups):
    """Admission/full producer owns the relationship, not a refreshed old proof."""
    header=copy.deepcopy(header);binding=header['policy_binding'];fields=binding['fields']
    records={name:identity(groups['policy/'+name]) for name in sorted(FAMILIES) if 'policy/'+name in groups and present(groups['policy/'+name])}
    for name in records:fields.pop(name,None)
    header['policy_binding']={'schema':BINDING,'fields':fields,'records':records}
    return header


def require(current,families=None,*,groups=None,header=None):
    _auth()
    if groups is None:groups=current.manifest['groups']
    if header is None:header=groups.get('source_globals/symbol_program',{}).get('header',{})
    binding=header.get('policy_binding',{})
    if binding.get('schema')!=BINDING:return False
    wanted=FAMILIES if families is None else set(families)&FAMILIES
    for family in wanted:
        group=groups.get('policy/'+family);expected=binding['records'].get(family)
        if group is not None and not present(group):
            if expected is None and group.get('kind')=='value' and group['object']['sha256']==binding['fields'].get(family):continue
            raise ValueError('primary policy requires explicit migration: '+family)
        if group is not None:
            from .definition_group_index import MetadataMap
            if not isinstance(group['chunks'],MetadataMap):
                from .definition_components import LEGACY_SCHEMA
                if current.manifest.get('schema')!=LEGACY_SCHEMA or expected is None:
                    raise ValueError('primary policy needs indexed admission')
                indexed=MetadataMap(current.store.root,expected['index'])
                if dict(indexed)!=group['chunks']:raise ValueError('stale historical primary policy binding: '+family)
                group={**group,'chunks':indexed}
        if (identity(group) if group is not None else None)!=expected:raise ValueError('stale primary policy binding: '+family)
    return True


def project_document(current,document,*,groups=None):
    """Cold full/native DTO projection after authenticating primary bindings."""
    program=document.get('source_globals',{}).get('symbol_program')
    if program is None or program.get('policy_binding',{}).get('schema')!=BINDING:return document
    require(current,groups=groups,header=program)
    program['policy_binding']={'schema':'source-policy-keys-v1','fields':{
        name:dc.sha(dc.canonical(value)) for name,value in document['policy'].items() if name!='entry_comments'}}
    return document


def changed_header(header,changes):
    result=copy.deepcopy(header)
    if result.get('policy_binding',{}).get('schema')!=BINDING:raise ValueError('primary policy header requires admission')
    for name,group in changes.items():
        family=name.removeprefix('policy/')
        if family in FAMILIES:result['policy_binding']['records'][family]=identity(group)
    return result


def admit(root,groups):
    """Install one primary encoding/header from an already validated producer."""
    from . import definition_components as cc
    from .definition_group_index import MetadataMap
    changed={}
    for family in FAMILIES:
        name='policy/'+family
        if name not in groups:continue
        group=groups[name]
        if not present(group):
            if group.get('kind')!='value':raise ValueError('primary policy admission requires current producer records: '+family)
            value=cc._read(root,group['object'])
            if not isinstance(value,list):continue
            group=cc._group(root,['policy',family],value)
        if not isinstance(group['chunks'],MetadataMap):group={**group,'chunks':MetadataMap.create(root,group['chunks'])}
        changed[name]=group
    # Bind against the proposed primary records. Admission's caller owns the
    # single root construction, just as the normal atomic publisher does.
    effective=ChainMap(changed,groups)
    marker='source_globals/symbol_program'
    if marker in effective:
        sg=effective[marker];changed[marker]={**sg,'header':bind_header(sg['header'],effective)}
    return changed


def migration(current):
    """Explicit encoding admission; existing semantic permissions stay exact.

    Old proofs still name their old dependencies and must widen/re-admit on
    use. Migrating an encoding must never turn an old proof into a new one.
    """
    from . import definition_components as cc
    changes={}
    for family in FAMILIES:
        name='policy/'+family;group=current.manifest['groups'].get(name)
        if group is None or present(group):continue
        value=current.value(name)
        if isinstance(value,list):changes[name]=cc._group(current.store.root,['policy',family],value)
    from .source_symbol_program import declaration_migration
    changes.update(declaration_migration(current))
    if not changes:return {}
    before=current.manifest['groups']
    groups=ChainMap(changes,before)
    marker='source_globals/symbol_program'
    if marker in groups:
        group=groups[marker]
        changes[marker]={**group,'header':bind_header(group['header'],groups)}
    return changes


def coordinate_rows(current,family,start,end,*,hunk=0):
    """Selected source interval using disjoint radix prefixes on the same root."""
    result=[];cursor=start
    while cursor<end:
        digits=0;span=1
        while span*16<=end-cursor and cursor%(span*16)==0:span*=16;digits+=1
        prefix=f'{cursor:08x}'[:8-digits]
        if not digits:prefix+=':'
        result.extend(selected(current,family,f'{hunk:08x}:'+prefix));cursor+=span
    return result


def meaning(value):
    """Definition geometry; source spelling stays in the canonical namespace."""
    result={k:v for k,v in value.items() if k not in ('source','citation')}
    result={**result,'fields':[{k:v for k,v in f.items() if k!='name'} for f in result.get('fields',[])]}
    return dc.sha(dc.canonical(result))


def interval_prefixes(start,end):
    while start<end:
        digits=0;span=1
        while span*16<=end-start and start%(span*16)==0:span*=16;digits+=1
        yield f'{start:08x}'[:8-digits]+(':' if not digits else '')
        start+=span


def dependency_selectors(document,view):
    """Native accepted lookups define selected policy inputs, including misses."""
    spans=[(view['request']['start'],view['producer_end']),(view['start'],view['end'])]
    selectors={name:{'keys':[],'prefixes':[]} for name in FAMILIES}
    seeds=[r for r in document['policy'].get('entry_register_seeds',[]) if r.get('hunk') in (None,0) and any(a<=r.get('entry_offset',-1)<b for a,b in spans)]
    names={r['struct_name'] for r in seeds if r.get('struct_name')}
    types={r['name']:r for r in document['policy'].get('custom_structs',[])}
    from amiga_reversing.disasm.target_metadata import custom_type_references
    pending=list(names)
    while pending:
        found=set(custom_type_references(types.get(pending.pop(),{})))-names
        names.update(found);pending.extend(found)
    selectors['custom_structs']['keys']=sorted(names)
    for a,b in spans:
        prefixes=list(interval_prefixes(a,b))
        selectors['entry_register_seeds']['prefixes'].extend('00000000:'+p for p in prefixes)
        selectors['seeded_code_entrypoints']['prefixes'].extend('00000000:'+p for p in prefixes)
    provenance=document.get('source_dependencies',{})
    if provenance.get('schema')!='restore-source-dependencies-v1' or provenance.get('observed_inputs_unavailable'):
        raise ValueError('missing native policy lookup provenance')
    final_lookup=False
    for r in provenance.get('rows',[]):
        if r['kind']!=13 or not any(a<=r['consumer']<b for a,b in spans):continue
        inputs=json.loads(r['semantic_inputs_json'])
        if not inputs.get('target_known') or inputs.get('invalid') or inputs.get('generated_platform'):
            raise ValueError('unclosed callable policy lookup')
        if r['consumer']==view['request']['site'] and inputs['target']==view['start']:final_lookup=True
        selectors['function_summaries']['prefixes'].append(f"direct:00000000:{inputs['target']:08x}:")
        selectors['function_summaries']['prefixes'].append(f"import:00000000:{r['consumer']:08x}:")
    if not final_lookup:raise ValueError('missing final accepted call lookup')
    for values in selectors.values():
        for key in values:values[key]=sorted(set(values[key]))
    return selectors


def entry_lookup_provenance(current, views, *, fresh=False):
    """Read the native lookup contributions used by accepted entry subjects.

    Source snapshots omit optional analysis reports. They still need the
    exact selected lookup records which certify this input contract, including
    absence. Use the existing owner index; never materialize the whole report
    or trust a caller-supplied empty diagnostics array.
    """
    from . import definition_owned_program as primary
    if primary.present(current):
        group=current.manifest['groups'].get(primary.PROOFS)
        if group is None:raise ValueError('accepted entry lookup ownership needs admission')
        primary.require_header(group,primary.PROOFS)
        if group.get('complete') is not True or group.get('scope')!=[0,current.manifest['header']['input']['size']]:
            raise ValueError('accepted entry lookup absence coverage is unknown')
        spans={(v['request']['start'],v['producer_end']) for v in views}|{(v['start'],v['end']) for v in views}
        descriptors={}
        for start,end in spans:
            for prefix in interval_prefixes(start,end):
                descriptors.update(group['chunks'].prefix_items('00000000:'+prefix.rstrip(':')))
        rows=[r for _,d in sorted(descriptors.items()) for r in primary.observations(current,d,fresh=fresh) if r['kind']==13]
        return {'schema':'restore-source-dependencies-v1','rows':rows}
    group = current.manifest['groups'].get('source_dependency_rows')
    if (group is None or group.get('path') != ['source_dependencies','rows']
            or not hasattr(group.get('chunks'),'prefix_items')):
        raise ValueError('accepted entry lookup ownership needs admission')
    spans = {(v['request']['start'],v['producer_end']) for v in views}
    spans.update((v['start'],v['end']) for v in views)
    descriptors = {}
    for start,end in sorted(spans):
        for prefix in interval_prefixes(start,end):
            for key,descriptor in group['chunks'].prefix_items('00000000:'+prefix):
                descriptors[key] = descriptor
    rows = []
    for key,descriptor in sorted(descriptors.items()):
        if fresh:
            from .definition_components import _read
            values = _read(current.store.root,descriptor)
        else:
            values = current._chunk('source_dependency_rows',descriptor)
        if (len(values)!=descriptor['count'] or any(
                descriptor['bucket'] != f"{r.get('section',0):08x}:{r['consumer']:08x}"
                or key.rsplit(':',1)[0] != descriptor['bucket'] for r in values)):
            raise ValueError('accepted entry lookup source ownership differs')
        rows.extend(r for r in values if r['kind']==13)
    return {'schema':'restore-source-dependencies-v1','rows':rows}


def _dependency(family,descriptor):
    if descriptor is None:return None
    if 'logical_record_key' in descriptor:
        return ({k:descriptor[k] for k in ('logical_record_key','meaning_sha256','references')} if family=='custom_structs' else
            {k:v for k,v in descriptor.items() if k not in ('ordinal','sha256','size','record_bytes')})
    if family=='custom_structs':return {k:descriptor[k] for k in ('ordinal','meaning_sha256','references')}
    return descriptor


def bind_reads(groups,selectors,*,inputs=None):
    if inputs is None and hasattr(groups,'current'):inputs=AcceptedPolicyInputs(groups.current,selectors)
    result={}
    for family,select in selectors.items():
        group=groups.get('policy/'+family)
        if not present(group):
            descriptor=empty_definition(group)
            result[family]={'empty_object':descriptor,'keys':{k:None for k in select['keys']},
                'prefixes':{p:{} for p in select['prefixes']}}
            continue
        chunks=group['chunks']
        result[family]={'keys':{key:_dependency(family,chunks.get(key) if inputs is None else inputs.descriptor(family,key)) for key in select['keys']},
            'prefixes':{prefix:{key:_dependency(family,d) for key,d in (chunks.prefix_items(prefix) if inputs is None else inputs.items(family,prefix))} for prefix in select['prefixes']}}
    return {'schema':'accepted-policy-read-set-v1','families':result}


class _PolicyClaim:
    """One frame's derived, immutable positive/negative policy assertion.

    This is not portable truth or an inference cache: the exact subject and
    complete claim must still match, and all consumed paths stay in the final
    operation guard. Changed/opaque subjects derive again through the same
    checker; no result or native handle survives frame close.
    """
    __slots__=('subject','reads','values')
    def __init__(self,subject,reads,values):
        object.__setattr__(self,'subject',subject)
        object.__setattr__(self,'reads',reads)
        object.__setattr__(self,'values',values)
    def __setattr__(self,*args):raise TypeError('immutable accepted policy claim')
    def __delattr__(self,*args):raise TypeError('immutable accepted policy claim')


def checked_selection(current,reads):
    from . import definition_resources as resources
    frame=resources.current()
    if frame is None:return _derive_selection(current,reads)
    _auth()
    from .definition_components import _publication_identity
    try:
        subject=(str(current.store.root),getattr(current.store,'owner',None),
                 _publication_identity(current.manifest))
    except TypeError:return _derive_selection(current,reads)
    closed=resources.freeze(reads)
    if not getattr(closed,'_proof_frozen',False):return _derive_selection(current,reads)
    for proof in frame.policy_claims:
        if proof.subject==subject and proof.reads==closed:return proof.values
    values=resources.freeze(_derive_selection(current,reads))
    if not getattr(values,'_proof_frozen',False):return values
    frame.policy_claims.append(_PolicyClaim(subject,closed,values))
    return values


def _derive_selection(current,reads,*,participants=None,inputs=None):
    """One authenticated selected policy handoff, including negative routes.

    Validate complete prefix/absence sets, then construct each PRIMARY value
    once. Aliases remain checked by the ordinary row codec; they are not extra
    copies of the same input or independent semantic definitions.
    """
    if (not isinstance(reads,dict) or reads.get('schema')!='accepted-policy-read-set-v1' or
            not isinstance(reads.get('families'),dict) or set(reads['families'])!=FAMILIES):
        raise ValueError('missing primary policy read-set')
    require(current);result={}
    if inputs is None and hasattr(current,'logical_claim'):
        inputs=AcceptedPolicyInputs(current,{f:{k:list(v[k]) for k in ('keys','prefixes')} for f,v in reads['families'].items()})
    if inputs is not None:inputs.require(current)
    projections=None if participants is None else [{} for _ in participants]
    for family,expected in reads['families'].items():
        if (not isinstance(expected,dict) or set(expected) not in ({'keys','prefixes'},{'keys','prefixes','empty_object'}) or
                any(not isinstance(expected[k],dict) for k in ('keys','prefixes')) or
                any(not isinstance(key,str) for k in ('keys','prefixes') for key in expected[k])):
            raise ValueError('malformed primary policy read-set')
        group=current.manifest['groups'].get('policy/'+family)
        if 'empty_object' in expected:
            if (empty_definition(group)!=expected['empty_object'] or any(v is not None for v in expected['keys'].values())
                    or any(expected['prefixes'].values())):raise ValueError('empty policy dependency changed: '+family)
            if group is not None:current._chunk('policy/'+family,group['object'])
            result[family]=[]
            if projections is not None:
                for projection in projections:projection[family]=[]
            continue
        if not present(group):raise ValueError('policy read-set admission changed')
        chunks=group['chunks'];routes={}
        for key,before in expected['keys'].items():
            descriptor=chunks.get(key) if inputs is None else inputs.descriptor(family,key)
            if _dependency(family,descriptor)!=before:raise ValueError('policy dependency changed: '+family+':'+key)
            if descriptor is not None:routes[key]=descriptor
        for prefix,before in expected['prefixes'].items():
            found=dict(chunks.prefix_items(prefix) if inputs is None else inputs.items(family,prefix))
            if {key:_dependency(family,d) for key,d in found.items()}!=before:
                raise ValueError('policy range/absence changed: '+family+':'+prefix)
            routes.update(found)
        primaries={d.get('alias_of',key) for key,d in routes.items()};values={}
        for primary in primaries:values[primary]=row(current,family,primary,group=group,inputs=inputs)
        for key,descriptor in routes.items():
            primary=descriptor.get('alias_of',key);value=values[primary]
            if value is None:raise ValueError('policy route does not identify its primary row')
            owner=chunks[primary] if inputs is None else inputs.descriptor(family,primary)
            actual,aliases=keys(family,value,owner['ordinal'],typed_consumers=hasattr(current,'logical_claim'))
            expected_owner=owner if key==primary else {**owner,'count':0,'alias_of':primary}
            if actual!=primary or key not in (primary,*aliases) or descriptor!=expected_owner:
                raise ValueError('policy alias omitted or mismatched')
        ordered=sorted(values,key=lambda k:((chunks[k] if inputs is None else inputs.descriptor(family,k))['ordinal'],k))
        result[family]=[values[key] for key in ordered]
        if projections is not None:
            for participant,projection in zip(participants,projections,strict=True):
                wanted=participant['families'][family]
                selected_keys=set(wanted['keys']) | {key for entries in wanted['prefixes'].values() for key in entries}
                owners={routes[key].get('alias_of',key) for key in selected_keys if key in routes}
                projection[family]=[values[key] for key in ordered if key in owners]
    return result if projections is None else projections


def _merge_read_sets(participants):
    """Authenticate one affected generation's exact claims once.

    Each participant receives only its own primary values. Overlapping claims
    must be identical; positive, negative and prefix obligations all survive.
    This object is local to the operation and never refreshes portable proofs.
    The final publisher independently authenticates consumed bytes as before.
    """
    merged={'schema':'accepted-policy-read-set-v1','families':{}}
    for reads in participants:
        if reads.get('schema')!=merged['schema'] or set(reads.get('families',{}))!=FAMILIES:
            raise ValueError('missing primary policy read-set')
        for family,claim in reads['families'].items():
            if set(claim) not in ({'keys','prefixes'},{'keys','prefixes','empty_object'}):
                raise ValueError('malformed primary policy read-set')
            previous=family in merged['families']
            combined=merged['families'].setdefault(family,{'keys':{},'prefixes':{}})
            if previous and ('empty_object' in combined)!=('empty_object' in claim):
                raise ValueError('inconsistent policy admission claims')
            if 'empty_object' in claim:
                if 'empty_object' in combined and combined['empty_object']!=claim['empty_object']:
                    raise ValueError('inconsistent empty policy claim')
                combined['empty_object']=claim['empty_object']
            for kind in ('keys','prefixes'):
                for key,value in claim[kind].items():
                    if key in combined[kind] and combined[kind][key]!=value:
                        raise ValueError('inconsistent policy dependency: '+family+':'+key)
                    combined[kind][key]=value
    return merged


def checked_selections(current,participants,*,inputs=None):
    """One generation borrows exact frame-owned proofs and derives missing ones.

    This uses the existing request proof owner, not a new cache/lifetime. Even
    borrowed obligations are merged to reject conflicting positive/negative
    evidence. Final consumed-byte integrity remains the publisher's obligation.
    """
    from . import definition_resources as resources
    from .definition_components import _publication_identity
    merged=_merge_read_sets(participants)
    frame=resources.current();subject=None
    if frame is not None:
        _auth()
        try:subject=(str(current.store.root),getattr(current.store,'owner',None),_publication_identity(current.manifest))
        except TypeError:pass
    values=[None]*len(participants);missing=[]
    for i,reads in enumerate(participants):
        closed=resources.freeze(reads)
        proof=next((p for p in frame.policy_claims if p.subject==subject and p.reads==closed),None) if subject is not None else None
        if proof is None:missing.append(i)
        else:values[i]=proof.values
    if missing:
        unproved=[participants[i] for i in missing]
        claims=merged if len(missing)==len(participants) else _merge_read_sets(unproved)
        derived=resources.freeze(_derive_selection(current,claims,participants=unproved,inputs=inputs))
        for i,value in zip(missing,derived,strict=True):
            values[i]=value
            if subject is not None:frame.policy_claims.append(_PolicyClaim(subject,resources.freeze(participants[i]),value))
    return resources.freeze(values)


def check_reads(current,reads):
    checked_selection(current,reads)
    return True


def semantic_entry(views):
    return [{k:v[k] for k in ('schema','start','end','request','dependencies','inputs','owned_region','contribution')} for v in views]


def bind_proof(record,groups,*,inputs=None,label_inputs=None):
    from .definition_type_scopes import bind_label_boundaries
    if 'policy_selectors' in record:record={**record,'policy_reads':bind_reads(groups,record['policy_selectors'],inputs=inputs)}
    return (bind_label_boundaries(record,groups) if label_inputs is None else
        bind_label_boundaries(record,groups,inputs=label_inputs))


def proof_dependencies(record,dependencies):
    excluded={'policy/'+f for f in FAMILIES} if 'policy_reads' in record else set()
    if 'label_reads' in record:excluded.update(('source_globals/labels','policy/seeded_code_labels'))
    from .definition_type_scopes import frontier_owns_output
    return {k:v for k,v in dependencies.items() if k not in excluded and not frontier_owns_output(record,k)}


def region_selectors(start,end,type_names,call_targets):
    """The complete declared policy read set of an admitted solver region."""
    prefixes=list(interval_prefixes(start,end))
    return {'custom_structs':{'keys':sorted(type_names),'prefixes':[]},
        'entry_register_seeds':{'keys':[],'prefixes':['00000000:'+p for p in prefixes]},
        'seeded_code_entrypoints':{'keys':[],'prefixes':['00000000:'+p for p in prefixes]},
        'function_summaries':{'keys':[],'prefixes':sorted(
            {f'direct:00000000:{target:08x}:' for target in call_targets} |
            {'direct:00000000:'+p for p in prefixes} |
            {'import:00000000:'+p for p in prefixes})}}


def empty_definition(group):
    """Explicit absent/null/empty definitions, never an unknown call effect."""
    if group is None:return None
    if group.get('kind')=='value' and group.get('object') in (
            {'sha256':dc.sha(b'null'),'size':4},{'sha256':dc.sha(b'[]'),'size':2}):return group['object']
    raise ValueError('policy read-set requires keyed admission')


def select_values(policy, selectors):
    """Admission projection of the SAME primary key/alias selection.

    Full admission already owns the complete logical policy. Current readers
    use ``selection`` on authenticated records; this never becomes a hot-path
    list adapter or a second persisted policy family.
    """
    if set(selectors) != FAMILIES:
        raise ValueError('incomplete accepted policy selector families')
    result = {}
    for family, select in selectors.items():
        values = []
        for ordinal, value in enumerate(policy.get(family, [])):
            key, aliases = keys(family, value, ordinal)
            routes = (key, *aliases)
            if (any(route in select['keys'] for route in routes)
                    or any(route.startswith(prefix) for route in routes for prefix in select['prefixes'])):
                values.append(value)
        result[family] = values
    return result


def selection(current,selectors,*,groups=None):
    """Borrow selected accepted rows in their native priority order.

    The caller binds/checks the selectors' positive and absent lookup set. No
    policy-family value, secondary index, native state or generated text lives
    in this projection. Aliases resolve to the one primary row object.
    """
    result={}
    if groups is None:groups=current.manifest['groups']
    for family,select in selectors.items():
        group=groups.get('policy/'+family)
        if not present(group):
            empty_definition(group)
            if group is not None:current._chunk('policy/'+family,group['object'])
            result[family]=[];continue
        keys=set(select['keys'])
        for prefix in select['prefixes']:keys.update(k for k,_ in group['chunks'].prefix_items(prefix))
        primaries={d.get('alias_of',key) for key in keys if (d:=group['chunks'].get(key)) is not None}
        result[family]=[row(current,family,key,group=group) for key in sorted(primaries,key=lambda k:(group['chunks'][k]['ordinal'],k))]
    return result
