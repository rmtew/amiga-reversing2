"""Closed canonical source representation, consumed by the existing native emitter.

No string scanner/resolver lives here. Native capture owns typed reference slots;
this bridge serializes those slots and supplies borrowed C arrays for resolution.
Not a fast-rename permission or a second authoring/export path.
"""
import copy
import ctypes as C
import json
from amiga_reversing.disasm.behaviour_validation import LoadedSource

LOADED_SOURCE=LoadedSource(__file__)

SCHEMA='accepted-source-symbols-v1'

class Symbol(C.Structure):
    _fields_=[(n,C.c_uint32) for n in ('origin','section','offset','declaration_kind','declaration_ordinal')]+[('name',C.c_char*256)]
class Use(C.Structure):
    _fields_=[(n,C.c_uint32) for n in ('kind','row','field','operand','symbol')]


def present(document):
    return 'symbol_program' in document.get('source_globals',{})


def require_binding(document):
    """Nominal producer ordinals are local to this exact semantic policy.

    Comments are independent. Semantic changes need producer re-admission;
    never reinterpret an old ordinal against a reordered type definition.
    """
    if not present(document):return
    from . import definition_checkpoint as dc
    expected=dc.sha(dc.canonical({k:v for k,v in document['policy'].items() if k!='entry_comments'}))
    if document['source_globals']['symbol_program'].get('policy_sha256')!=expected:
        raise ValueError('canonical source policy changed; producer re-admission required')


def _seal(document):
    from . import definition_checkpoint as dc
    document['source_definition_admission_sha256']=dc.sha(dc.canonical({k:document[k]
        for k in ('source_globals','source_selections','source_presentation')}))
    return dc.seal(document)


def resolve(dll, globals_, instructions, definitions):
    from . import source_definition_records as sr
    program=definitions.get('symbol_program')
    if program is None:return
    LOADED_SOURCE.require_current()
    if set(program)!= {'schema','owner','namespace','symbols','uses','policy_sha256'} or program['schema']!=SCHEMA or program['owner']!='self' or program['namespace']!='source-global':
        raise ValueError('incompatible canonical source owner/namespace')
    symbols=(Symbol*len(program['symbols']))(*(sr._record(Symbol,r) for r in program['symbols']))
    uses=(Use*len(program['uses']))(*(sr._record(Use,r) for r in program['uses']))
    function=dll.m68k_render_source_symbols_resolve
    function.argtypes=[C.POINTER(sr.Globals),C.POINTER(sr.Instruction),C.c_size_t,C.POINTER(Symbol),C.c_size_t,C.POINTER(Use),C.c_size_t]
    function.restype=C.c_int
    if function(C.byref(globals_),instructions,len(instructions),symbols,len(symbols),uses,len(uses)):
        raise ValueError('canonical source references/namespace refused')


def capture(document,*,profile=None):
    """Explicit admission of actual native accepted source DTOs, no discovery.

    Old representation stays supported for producer classes this cut refuses.
    Source naming policy remains authored input; no duplicate source spelling
    survives in the canonical operand/expression/label/declaration records.
    """
    from . import definition_checkpoint as dc,source_definition_records as sr
    LOADED_SOURCE.require_current()
    if present(document):raise ValueError('source symbols already admitted')
    # Eligibility is a typed source-record grammar, never a token scan. Other
    # body producers may introduce names outside the fields interned below.
    for unit in document['source_selections']:
        if unit['kind']=='instruction':continue
        if unit['kind']!='structured_data':
            raise ValueError('canonical source body producer unsupported; retain broad representation')
        owner=unit.get('selected_owner',{})
        if owner.get('kind') not in ('words','longs') or any(owner.get(k) for k in
                ('struct_name','field_name','c_type','pointer_struct','value_domain','constant_name','pointer_symbol_group')):
            raise ValueError('canonical source structured producer unsupported; retain broad representation')
        if (owner.get('field_type') not in (None,'word','long','pointer') or
                owner.get('table_kind') not in (None,'pointer') or
                owner.get('table_base_expression') not in (None,'target_label') or
                owner.get('semantic_role') not in (None,'pointer_table')):
            raise ValueError('canonical source table producer unsupported; retain broad representation')
    dll=dc.cb._platform_file_dll(dc.ROOT)
    if dc.cb.native_backend_identity(dc.ROOT)['sha256']!=document['backend_sha256']:
        raise ValueError('canonical source engine differs')
    program,keep=sr.prepare_program(dll,document)
    function=dll.m68k_render_source_symbols_capture_json_alloc
    function.argtypes=[C.POINTER(sr.Globals),C.POINTER(sr.Instruction),C.c_size_t,C.POINTER(C.c_void_p)]
    function.restype=C.c_int
    output=C.c_void_p()
    try:
        if function(C.byref(program.globals),program.instructions,program.instruction_count,C.byref(output)) or not output.value:
            raise ValueError('canonical source producer unsupported; retain broad representation')
        encoded=json.loads(C.string_at(output).decode('utf-8'))
    finally:
        if output.value:dll.platform_file_free_text(output)
    # These optional closed-scope proofs bind the old named source encoding.
    # Invalidate them explicitly at this one-time representation admission;
    # do not silently refresh hashes or retain a false scoped-save permission.
    for group in ('source_expression_ownership','source_record_views','source_routine_inputs'):
        if document.get(group):raise ValueError('active source views need canonical producer integration; retain broad representation')
    result=copy.deepcopy(document)
    for group in ('source_type_inputs','source_routine_boundaries','source_scope_epoch','record_projection_inputs','source_policy_inputs'):
        result.pop(group,None)
    result['source_globals']=encoded['globals']
    result['source_globals'].pop('identifier_contract',None)
    for index,row in enumerate(result['source_globals']['labels']):
        row.pop('identifier_definition',None);row['source_symbol_row']=index
    result['source_globals']['symbol_program']={'schema':SCHEMA,'owner':'self','namespace':'source-global',
        'symbols':encoded['symbols'],'uses':encoded['uses'],
        'policy_sha256':dc.sha(dc.canonical({k:v for k,v in document['policy'].items() if k!='entry_comments'}))}
    iterator=iter(enumerate(encoded['instructions']))
    for row in result['source_selections']:
        row.pop('identifier_contribution',None)
        if row['kind']=='instruction':
            index,definition=next(iterator);row['instruction_definition']=definition;row['source_symbol_row']=index
    if next(iterator,None) is not None:raise ValueError('native instruction record count differs')
    if profile is not None:profile.update(encoded['work'])
    return _seal(result)


def validate(document, raw):
    if not present(document):return
    LOADED_SOURCE.require_current()
    from . import definition_checkpoint as dc,source_definition_records as sr
    if document['source_globals'].get('identifier_contract') is not None:
        raise ValueError('canonical source cannot carry parallel identifier contributions')
    if any('identifier_contribution' in row for row in document['source_selections']):
        raise ValueError('canonical source cannot carry parallel operand contributions')
    dll=dc.cb._platform_file_dll(dc.ROOT)
    if dc.cb.native_backend_identity(dc.ROOT)['sha256']!=document['backend_sha256']:
        raise ValueError('canonical source engine differs')
    labels=document['source_globals']['labels']
    if any(row.get('source_symbol_row')!=index for index,row in enumerate(labels)):
        raise ValueError('canonical label source ownership differs')
    instructions=[row for row in document['source_selections'] if row['kind']=='instruction']
    if any(row.get('source_symbol_row')!=index for index,row in enumerate(instructions)):
        raise ValueError('canonical instruction source ownership differs')
    # Hydrate into private arrays. Native resolution never mutates definitions.
    program,keep=sr.prepare_program(dll,document)
    # Keep the existing byte-local accepted-instruction check. Structural
    # reference resolution alone must not admit a changed operand/form DTO.
    check=dll.m68k_render_source_instruction_identifiers_json_alloc
    check.argtypes=[C.c_void_p,C.c_uint32,C.POINTER(sr.Instruction),C.POINTER(C.c_void_p),C.POINTER(C.c_size_t)]
    check.restype=C.c_int
    for index in range(program.instruction_count):
        output=C.c_void_p()
        try:
            if check(raw,len(raw),C.byref(program.instructions[index]),C.byref(output),None) or not output.value:
                raise ValueError('canonical source instruction disagrees with original bytes')
        finally:
            if output.value:dll.platform_file_free_text(output)


def validate_changes(base, changes, removed, *, restore_prior=None):
    """Closed representation check at the existing atomic component boundary.

    This deliberately materializes the whole source program. Bounded normal
    writes are NOT qualified by this implementation; no scope/cache bypass.
    """
    marker='source_globals/symbol_program'
    touched=set(changes)|set(removed)
    if not any(n.startswith(('source_globals/','source_presentation/')) or n=='source_selections' or (n.startswith('policy/') and n!='policy/entry_comments') for n in touched):return
    if marker not in base.manifest['groups'] and marker not in changes:return
    LOADED_SOURCE.require_current()
    if partition_delta(base,changes,removed):return
    if marker in removed:
        if restore_prior is None or restore_prior.store.root!=base.store.root or restore_prior.manifest['header']!=base.manifest['header']:
            raise ValueError('canonical source requires explicit validated re-admission')
        for name in base.manifest['groups'].keys()|changes.keys()|restore_prior.manifest['groups'].keys():
            if not(name.startswith('source_globals/') or name=='source_selections'):continue
            proposed=None if name in removed else changes.get(name,base.manifest['groups'].get(name))
            if proposed!=restore_prior.manifest['groups'].get(name):raise ValueError('canonical inverse differs from prior source program')
        return
    document=base.document()
    for name in removed:
        path=base.manifest['groups'][name]['path']
        cursor=document
        for p in path[:-1]:cursor=cursor[p]
        cursor.pop(path[-1],None)
    for name,group in changes.items():
        if not(group['path'][0] in ('source_globals','source_selections','source_presentation','policy')):continue
        if '/'.join(group['path'])!=name:raise ValueError('canonical source component path differs')
        cursor=document
        for p in group['path'][:-1]:cursor=cursor.setdefault(p,{})
        cursor[group['path'][-1]]=copy.deepcopy(base._borrow_value(name,group=group))
    if not present(document):raise ValueError('canonical source program missing')
    validate(document,base.raw)


GROUP='source_globals/symbol_program'
FORMAT='source-symbol-components-v1'


def partition(value, put):
    """Primary symbol objects; namespace and ID keys share the same object.

    Typed uses are owned by native source records. This is the existing owner
    component index, not a separately persisted reverse lookup/cache.
    """
    LOADED_SOURCE.require_current()
    header={k:copy.deepcopy(v) for k,v in value.items() if k not in ('symbols','uses')}
    chunks={}
    for index,symbol in enumerate(value['symbols']):
        named='n:'+symbol['name']
        if named in chunks:raise ValueError('canonical namespace collision')
        descriptor={**put([symbol]),'symbol':index,'count':1}
        chunks[f's:{index:08x}']=descriptor;chunks[named]=descriptor
    owners={}
    for use in value['uses']:owners.setdefault(f"u:{use['kind']:08x}:{use['row']:08x}",[]).append(use)
    for key,uses in owners.items():chunks[key]={**put(uses),'count':len(uses)}
    return {'path':['source_globals','symbol_program'],'kind':'symbol-program','format':FORMAT,
        'header':header,'symbol_count':len(value['symbols']),'use_count':len(value['uses']),
        'count':len(value['symbols'])+len(value['uses']),'chunks':chunks}


def materialize(current, group):
    LOADED_SOURCE.require_current()
    if group.get('format')!=FORMAT:raise ValueError('canonical symbol components need admission')
    chunks=group['chunks'];symbols=[];uses=[];seen=0
    for index in range(group['symbol_count']):
        descriptor=chunks[f's:{index:08x}'];rows=current._chunk(GROUP,descriptor)
        if len(rows)!=1 or descriptor.get('symbol')!=index:raise ValueError('canonical symbol identity differs')
        symbol=rows[0]
        if chunks.get('n:'+symbol['name'])!=descriptor:raise ValueError('canonical namespace definition differs')
        symbols.append(copy.deepcopy(symbol))
    for key in chunks:
        if not key.startswith('u:'):continue
        descriptor=chunks[key];rows=current._chunk(GROUP,descriptor)
        if len(rows)!=descriptor['count'] or any(key!=f"u:{r['kind']:08x}:{r['row']:08x}" for r in rows):
            raise ValueError('canonical source use ownership differs')
        uses.extend(copy.deepcopy(rows));seen+=1
    if len(uses)!=group['use_count'] or len(chunks)!=2*len(symbols)+seen:
        raise ValueError('canonical source contribution omitted or added')
    return {**copy.deepcopy(group['header']),'symbols':symbols,
            'uses':sorted(uses,key=lambda u:(u['kind'],u['row'],u['field'],u['operand']))}


def read_symbol(current,index,*,group=None):
    LOADED_SOURCE.require_current()
    group=current.manifest['groups'][GROUP] if group is None else group
    if group.get('format')!=FORMAT:raise ValueError('canonical symbol components need admission')
    descriptor=group['chunks'][f's:{index:08x}'];rows=current._chunk(GROUP,descriptor)
    if descriptor.get('symbol')!=index or len(rows)!=1:raise ValueError('canonical symbol identity differs')
    symbol=rows[0]
    if group['chunks'].get('n:'+symbol['name'])!=descriptor:
        raise ValueError('canonical namespace alias differs')
    return copy.deepcopy(symbol)


def owned_uses(current,kind,row):
    LOADED_SOURCE.require_current()
    group=current.manifest['groups'][GROUP]
    if group.get('format')!=FORMAT:raise ValueError('canonical source uses need admission')
    descriptor=group['chunks'].get(f'u:{kind:08x}:{row:08x}')
    if descriptor is None:return []
    uses=current._chunk(GROUP,descriptor)
    if len(uses)!=descriptor['count'] or any(u['kind']!=kind or u['row']!=row for u in uses):
        raise ValueError('canonical use record differs')
    return copy.deepcopy(uses)


def selected(current,kind,row,*,instruction=None,label=None,replacement=None):
    """Same native slot resolver on an authenticated source record, no planner."""
    LOADED_SOURCE.require_current()
    from . import source_definition_records as sr,definition_checkpoint as dc
    uses=owned_uses(current,kind,row);ids=sorted({u['symbol'] for u in uses})
    definitions=[(replacement[i] if replacement and i in replacement else read_symbol(current,i)) for i in ids]
    local={index:n for n,index in enumerate(ids)}
    refs=[{**u,'row':0,'symbol':local[u['symbol']]} for u in uses]
    symbols=(Symbol*len(definitions))(*(sr._record(Symbol,r) for r in definitions))
    references=(Use*len(refs))(*(sr._record(Use,r) for r in refs))
    labels=(sr.Label*1)(sr._record(sr.Label,label)) if label is not None else (sr.Label*0)()
    ins=(sr.Instruction*1)(sr.instruction(instruction,_unresolved_symbols=True)) if instruction is not None else (sr.Instruction*0)()
    globals_=sr.Globals();globals_.labels=labels;globals_.label_count=len(labels)
    dll=dc.cb._platform_file_dll(dc.ROOT)
    function=dll.m68k_render_source_symbol_slots_resolve
    function.argtypes=[C.POINTER(sr.Globals),C.POINTER(sr.Instruction),C.c_size_t,C.POINTER(Symbol),C.c_size_t,C.POINTER(Use),C.c_size_t]
    function.restype=C.c_int
    if function(C.byref(globals_),ins,len(ins),symbols,len(symbols),references,len(references)):
        raise ValueError('canonical selected source binding refused')
    if label is not None:
        return {'name':labels[0].name.decode(),'storage_name':labels[0].storage_name.decode()}
    output=C.c_void_p();encode=dll.m68k_render_instruction_definition_json_alloc
    encode.argtypes=[C.POINTER(sr.Instruction),C.POINTER(C.c_void_p)];encode.restype=C.c_int
    try:
        if encode(C.byref(ins[0]),C.byref(output)) or not output.value:raise ValueError('canonical instruction DTO refused')
        return json.loads(C.string_at(output))
    finally:
        if output.value:dll.platform_file_free_text(output)


def policy(current,changes=None):
    result={}
    for name in current.manifest['groups']:
        if name.startswith('policy/'):
            result[name.split('/',1)[1]]=current.value(name)
    if changes:
        for name,group in changes.items():
            if name.startswith('policy/'):
                result[name.split('/',1)[1]]=copy.deepcopy(current._borrow_value(name,group=group))
    return result


def label_at(current,offset):
    LOADED_SOURCE.require_current()
    group=current.manifest['groups']['source_globals/labels']
    descriptor=group['chunks'].get(f'00000000:{offset:08x}')
    rows=[] if descriptor is None else [r for _,r in current._chunk('source_globals/labels',descriptor)
        if r.get('source_offset',0)==offset]
    if len(rows)!=1:raise ValueError('canonical label owner is ambiguous')
    row=copy.deepcopy(rows[0])
    if type(row.get('source_symbol_row')) is not int:raise ValueError('canonical label source needs versioned admission')
    names=selected(current,3,row['source_symbol_row'],label=row)
    return row,names


def source_unit_at(current,offset):
    from .definition_group_index import MetadataMap
    group=current.manifest['groups']['source_selections'];chunks=group['chunks']
    if not isinstance(chunks,MetadataMap):raise ValueError('canonical source needs indexed selections')
    descriptor=chunks.floor(f'00000000:{offset//group.get("page_size",256):08x}')
    rows=[] if descriptor is None else current._chunk('source_selections',descriptor)
    matches=[(ordinal,row) for ordinal,row in rows if row['section_index']==0 and row['source_offset']==offset]
    if len(matches)!=1:raise ValueError('canonical source owner is not an exact boundary')
    return group,descriptor,rows,matches[0]


def partition_delta(base,changes,removed):
    """Certify the closed names-only delta; never infer wider semantics.

    Reference-slot objects are unchanged. Their namespace/ID aliases and the
    single owned data annotation change atomically through the same publisher.
    Policy is still deliberately coarse and measured, not a bounded claim.
    """
    LOADED_SOURCE.require_current()
    from . import definition_components as cc,definition_checkpoint as dc
    if removed or GROUP not in changes:return False
    old=base.manifest['groups'].get(GROUP);new=changes[GROUP]
    if not old or old.get('format')!=FORMAT or new.get('format')!=FORMAT:return False
    if set(changes)-{GROUP,'policy/seeded_entities','source_selections'}:return False
    if {k:v for k,v in old.items() if k not in ('chunks','header')}!={k:v for k,v in new.items() if k not in ('chunks','header')}:return False
    if {k:v for k,v in old['header'].items() if k!='policy_sha256'}!={k:v for k,v in new['header'].items() if k!='policy_sha256'}:return False
    from .definition_group_index import MetadataMap
    if not isinstance(new['chunks'],MetadataMap):return False
    changed=new['chunks'].changed_keys(old['chunks'])
    ids=[int(k[2:],16) for k in changed if k.startswith('s:')]
    if len(ids)!=1 or any(not k.startswith(('s:','n:')) for k in changed):return False
    index=ids[0];before=read_symbol(base,index,group=old);after=read_symbol(base,index,group=new)
    if {k:v for k,v in before.items() if k!='name'}!={k:v for k,v in after.items() if k!='name'}:return False
    if before['origin']!=1 or before['section']!=0:return False
    expected={f's:{index:08x}','n:'+before['name'],'n:'+after['name']}
    if set(changed)!=expected or old['chunks'].get('n:'+after['name']) is not None or new['chunks'].get('n:'+before['name']) is not None:
        raise ValueError('canonical namespace collision or incomplete replacement')
    label,_=label_at(base,before['offset'])
    selected(base,3,label['source_symbol_row'],label=label,replacement={index:after})
    old_policy=policy(base);new_policy=policy(base,changes)
    old_entities=old_policy.get('seeded_entities',[]);new_entities=new_policy.get('seeded_entities',[])
    if len(old_entities)!=len(new_entities):return False
    changes_in_policy=[]
    for ordinal,(a,b) in enumerate(zip(old_entities,new_entities,strict=True)):
        if a!=b:
            if a.get('addr')!=before['offset'] or a.get('name')!=before['name'] or b.get('name')!=after['name'] or {k:v for k,v in a.items() if k!='name'}!={k:v for k,v in b.items() if k!='name'}:return False
            changes_in_policy.append(ordinal)
    if len(changes_in_policy)!=1:return False
    if new['header']['policy_sha256']!=dc.sha(dc.canonical({k:v for k,v in new_policy.items() if k!='entry_comments'})):
        raise ValueError('canonical namespace policy binding differs')
    if 'source_selections' not in changes:return False
    old_units=base.manifest['groups']['source_selections'];new_units=changes['source_selections']
    keys=new_units['chunks'].changed_keys(old_units['chunks'])
    if len(keys)!=1:return False
    a=base._chunk('source_selections',old_units['chunks'][keys[0]])
    b=base._chunk('source_selections',new_units['chunks'][keys[0]])
    expected_rows=copy.deepcopy(a);count=0
    for _,unit in expected_rows:
        if unit['source_offset']==before['offset'] and unit['kind']=='structured_data' and unit.get('selected_owner',{}).get('label')==before['name']:
            unit['selected_owner']['label']=after['name'];count+=1
    if count!=1 or b!=expected_rows:return False
    return True


def save_rename(current,directory,source,intents,comments,pending):
    LOADED_SOURCE.require_current()
    from . import definition_components as cc,definition_checkpoint as dc
    from amiga_reversing.disasm.effective_metadata import reduce_definition_label_intent
    from amiga_reversing.disasm.target_metadata import TargetMetadata
    if comments or len(intents)!=1 or intents[0][0]!='label.rename':raise ValueError('canonical edit requires wider producer admission')
    payload=intents[0][1];request=payload['label'];offset=request['addr']
    if request.get('address_domain','source')!='source' or request.get('hunk',0)!=0:raise ValueError('canonical rename requires an authored raw data owner')
    with cc.object_access(current.store.root) as access:
        group=current.manifest['groups'][GROUP]
        label,names=label_at(current,offset)
        if label.get('has_storage_label'):raise ValueError('canonical storage-alias rename remains wider')
        uses=owned_uses(current,3,label['source_symbol_row'])
        claims=[u for u in uses if u['field']==0]
        if len(claims)!=1:raise ValueError('canonical label declaration omitted')
        index=claims[0]['symbol'];symbol=read_symbol(current,index)
        name=request['name']
        if group['chunks'].get('n:'+name) is not None:raise ValueError('canonical namespace collision')
        replacement={**symbol,'name':name}
        selected(current,3,label['source_symbol_row'],label=label,replacement={index:replacement})
        before=policy(current)
        matches=[r for r in before.get('seeded_entities',[]) if r.get('hunk',0)==0 and r.get('addr')==offset and r.get('name')==symbol['name']]
        if len(matches)!=1:raise ValueError('canonical rename requires one authored data owner')
        fields=reduce_definition_label_intent(directory,TargetMetadata.from_dict(before),payload,
            binary_source=source,intent_identity='current_definition:'+current.revision)
        after={**before,**fields}
        if set(fields)!={'seeded_entities'}:raise ValueError('canonical rename requires wider policy ownership')
        descriptor={**cc._put(current.store.root,[replacement]),'symbol':index,'count':1}
        new={**group,'header':{**group['header'],'policy_sha256':dc.sha(dc.canonical({k:v for k,v in after.items() if k!='entry_comments'}))},
            'chunks':group['chunks'].changed({f's:{index:08x}':descriptor,'n:'+name:descriptor},removed=['n:'+symbol['name']])}
        units,old_descriptor,rows,(ordinal,unit)=source_unit_at(current,offset)
        if unit['kind']!='structured_data' or unit.get('selected_owner',{}).get('label')!=symbol['name']:
            raise ValueError('canonical data annotation ownership differs')
        new_rows=copy.deepcopy(rows)
        for position,row in new_rows:
            if position==ordinal:row['selected_owner']['label']=name
        key=f'00000000:{offset//units.get("page_size",256):08x}'
        new_units={**units,'chunks':units['chunks'].changed({key:{**old_descriptor,**cc._put(current.store.root,new_rows)}})}
        changes={GROUP:new,'policy/seeded_entities':cc._group(current.store.root,['policy','seeded_entities'],after['seeded_entities']),
            'source_selections':new_units}
        expected={n:current.manifest['groups'][n] for n in current.manifest['groups'] if n.startswith('policy/') and n!='policy/entry_comments'}
        expected.update({GROUP:group,'source_selections':units,'source_globals/labels':current.manifest['groups']['source_globals/labels']})
        changed=cc.ScopedComponentUpdate(current,changes,expected,objects=access).commit()
    profile={'scope':'canonical source definition replacement; coarse policy snapshot retained',
        'ordinary_work':{'whole_owner_document_materialized':False,'whole_policy_materialized':True,
            'materialized_definition_rows':0,
            'top_level_policy_rows_materialized':sum(len(v) if isinstance(v,list) else 1 for v in before.values()),
            'source_selections_replanned':0,'accepted_cfg_input_instructions':0,'accepted_cfg_input_bytes':0,
            'distinct_semantic_owners_reopened':1,
            'counter_limits':'Definition rows count whole-document materialization only; policy rows are top-level values, not allocator or nested-field counts.'}}
    pending['reconciliation']=profile
    changed.commit_profile['reconciliation']=profile
    changed.commit_profile['canonical_symbol_replacement']=True
    changed.intent_details=[]
    return changed
