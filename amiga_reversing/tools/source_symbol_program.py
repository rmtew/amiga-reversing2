"""Closed canonical source representation, consumed by the existing native emitter.

No string scanner/resolver lives here. Native capture owns typed reference slots;
this bridge serializes those slots and supplies borrowed C arrays for resolution.
Names-only saves require the closed native producer model and unique authored
ownership. The same emitter and atomic owner publisher consume these records.
"""
import copy
import ctypes as C
import json
from amiga_reversing.disasm.behaviour_validation import LoadedSource

LOADED_SOURCE=LoadedSource(__file__)

SCHEMA='accepted-source-symbols-v3'
PREVIOUS_SCHEMA='accepted-source-symbols-v2'
LEGACY_SCHEMA='accepted-source-symbols-v1'

DECLARATION_IDENTITY='source-declaration-claims-v1'


def declaration_key(row):
    """Owner-relative primary claim; emission position is deliberately absent."""
    if row.get('kind')==1 and row.get('has_source_target'):
        return f"p:{row.get('section_index',0):08x}:{row.get('offset',0):08x}"
    if row.get('kind')!=3 or not row.get('nominal_type_plus_one'):
        raise ValueError('declaration has no supported nominal owner claim')
    return f"n:{row['nominal_type_plus_one']:08x}:{row.get('nominal_field_plus_one',0):08x}"


def use_key(kind,row):
    if kind==2 and isinstance(row,str):
        import re
        if re.fullmatch(r'[np]:[0-9a-f]{8}:[0-9a-f]{8}',row) is None:
            raise ValueError('invalid declaration owner key')
        return f'u:{kind:08x}:'+row
    return f'u:{kind:08x}:{row:08x}'


def _native_symbol(value,positions=None):
    if 'declaration_key' not in value:return value
    expected=f"n:{value['section']:08x}:{value['offset']:08x}"
    if (value['origin']!=2 or value['declaration_kind']!=3 or not value['section']
            or value['declaration_key']!=expected or 'declaration_ordinal' in value):
        raise ValueError('nominal symbol declaration owner differs')
    if positions is not None and expected not in positions:
        raise ValueError('nominal declaration claim missing')
    return {k:v for k,v in value.items() if k!='declaration_key'}|{
        'declaration_ordinal':0 if positions is None else positions[expected]}


def claim_declarations(program,declarations):
    """Checked representation admission from the existing complete producer.

    Unsupported declarations keep their old full reader, never guessed keys.
    This is cold admission/migration, not an ordinary selected input adapter.
    """
    if program.get('declaration_identity')==DECLARATION_IDENTITY:return program
    positions={};rows={}
    for n,row in enumerate(declarations):
        try:key=declaration_key(row)
        except ValueError:continue
        if key in rows:raise ValueError('ambiguous declaration owner claim')
        positions[n]=key;rows[key]=row
    for symbol in program['symbols']:
        if symbol['origin']!=2:continue
        ordinal=symbol['declaration_ordinal'];key=positions.get(ordinal)
        if (key is None or key!=f"n:{symbol['section']:08x}:{symbol['offset']:08x}"
                or symbol['declaration_kind']!=3):return program
    if any(u['kind']==2 and u['row'] not in positions for u in program['uses']):return program
    result=copy.deepcopy(program);result['declaration_identity']=DECLARATION_IDENTITY
    for symbol in result['symbols']:
        if symbol['origin']==2:symbol['declaration_key']=positions[symbol.pop('declaration_ordinal')]
    for use in result['uses']:
        if use['kind']==2:use['row']=positions[use['row']]
    return result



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
    program=document['source_globals']['symbol_program']
    actual={k:v for k,v in document['policy'].items() if k!='entry_comments'}
    if program['schema']==LEGACY_SCHEMA:
        if program.get('policy_sha256')!=dc.sha(dc.canonical(actual)):
            raise ValueError('canonical source policy changed; producer re-admission required')
    elif program.get('policy_binding')!={'schema':'source-policy-keys-v1',
            'fields':{k:dc.sha(dc.canonical(v)) for k,v in actual.items()}}:
        raise ValueError('canonical source policy keys changed; producer re-admission required')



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
    binding_key='policy_sha256' if program.get('schema')==LEGACY_SCHEMA else 'policy_binding'
    if set(program)!= {'schema','owner','namespace','symbols','uses',binding_key}|({'declaration_identity'} if 'declaration_identity' in program else set()) or program['schema'] not in (SCHEMA,PREVIOUS_SCHEMA,LEGACY_SCHEMA) or program['owner']!='self' or program['namespace']!='source-global':
        raise ValueError('incompatible canonical source owner/namespace')
    claimed=program.get('declaration_identity')
    if claimed not in (None,DECLARATION_IDENTITY):raise ValueError('incompatible declaration identity')
    positions={}
    if claimed:
        for n,row in enumerate(definitions['declarations']):
            try:key=declaration_key(row)
            except ValueError:continue
            if key in positions:raise ValueError('ambiguous declaration owner claim')
            positions[key]=n
        if any(r['origin']==2 and 'declaration_key' not in r for r in program['symbols']):
            raise ValueError('nominal declaration identity missing')
    symbols=(Symbol*len(program['symbols']))(*(sr._record(Symbol,_native_symbol(r,positions if claimed else None)) for r in program['symbols']))
    uses_rows=[]
    for use in program['uses']:
        if claimed and use['kind']==2:
            if use['row'] not in positions:raise ValueError('declaration use owner missing')
            use={**use,'row':positions[use['row']]}
        uses_rows.append(use)
    if program['schema']==SCHEMA:
        rows=definitions['expressions']
        if any(type(r.get('source_symbol_row')) is not int or not 0<=r['source_symbol_row']<2**32 for r in rows):raise ValueError('invalid accepted expression identity')
        mapping={r['source_symbol_row']:i for i,r in enumerate(rows)}
        if len(mapping)!=len(rows):raise ValueError('ambiguous accepted expression identity')
        if any(u['kind']==1 and u['row'] not in mapping for u in uses_rows):raise ValueError('omitted accepted expression owner')
        uses_rows=[{**u,'row':mapping[u['row']]} if u['kind']==1 else u for u in uses_rows]
    uses=(Use*len(uses_rows))(*(sr._record(Use,r) for r in uses_rows))
    function=dll.m68k_render_source_symbols_resolve
    function.argtypes=[C.POINTER(sr.Globals),C.POINTER(sr.Instruction),C.c_size_t,C.POINTER(Symbol),C.c_size_t,C.POINTER(Use),C.c_size_t]
    function.restype=C.c_int
    if function(C.byref(globals_),instructions,len(instructions),symbols,len(symbols),uses,len(uses)):
        raise ValueError('canonical source references/namespace refused')


def capture(document,*,profile=None,owned=None):
    """Explicit initial representation admission; not an ordinary edit."""
    return project(document,profile=profile,owned=owned)


def resolved(document):
    """Private native-resolved DTOs for the existing readers and solver.

    Canonical records remain authoritative. No name scan or persisted duplicate
    spellings; the emitter uses this same native slot resolver.
    """
    if not present(document):return document
    from . import definition_checkpoint as dc,source_definition_records as sr
    dll=dc.cb._platform_file_dll(dc.ROOT)
    program,keep=sr.prepare_program(dll,document)
    function=dll.m68k_render_source_program_json_alloc
    function.argtypes=[C.POINTER(sr.Globals),C.POINTER(sr.Instruction),C.c_size_t,C.POINTER(C.c_void_p)]
    function.restype=C.c_int;output=C.c_void_p()
    try:
        if function(C.byref(program.globals),program.instructions,program.instruction_count,C.byref(output)) or not output.value:
            raise ValueError('resolved accepted source DTO refused')
        encoded=json.loads(C.string_at(output.value))
    finally:
        if output.value:dll.platform_file_free_text(output)
    result=copy.deepcopy(document);result['source_globals']=encoded['globals']
    rows=iter(encoded['instructions'])
    for row in result['source_selections']:
        row.pop('source_symbol_row',None)
        if row['kind']=='instruction':row['instruction_definition']=next(rows)
    if next(rows,None) is not None:raise ValueError('resolved source instruction count differs')
    return _seal(result)


def require_source_bodies(document,owned=None):
    from .source_definition_records import OwnedOutputReplacement
    if owned is not None and type(owned) is not OwnedOutputReplacement:
        raise ValueError('unknown output ownership contract')
    # Eligibility is a typed source-record grammar, never a token scan. Other
    # body producers may introduce names outside the fields interned below.
    for unit in document['source_selections']:
        if unit['kind']=='instruction':continue
        if unit['kind']=='bytes' and owned is not None and owned.permits_numeric_body(document,unit):continue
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


def project(document,*,profile=None,schema=SCHEMA,owned=None):
    """Canonicalize native-owned accepted output before the one publication.

    Admission and ordinary semantic output use this same native producer.
    Semantic proofs must be independently derived against its final records;
    they are never made current by updating their old dependency digests.
    """
    from . import definition_checkpoint as dc,source_definition_records as sr
    LOADED_SOURCE.require_current()
    if present(document):raise ValueError('source symbols already admitted')
    if schema not in (SCHEMA,PREVIOUS_SCHEMA):raise ValueError('explicit source schema admission required')
    require_source_bodies(document,owned)
    dll=dc.cb._platform_file_dll(dc.ROOT)
    if dc.cb.native_backend_identity(dc.ROOT)['sha256']!=document['backend_sha256']:
        raise ValueError('canonical source engine differs')
    program,keep=sr.prepare_program(dll,document)
    if owned is not None:require_numeric_bodies(dll,program,document)
    encoded=sr.AcceptedProgramInput({k:document[k] for k in ('member','input','context','backend_sha256')},
        program.globals,program.instructions,program.instruction_count,keep).capture(dll)
    return install_program(document,encoded,schema=schema,profile=profile)


def install_program(document,encoded,*,schema=SCHEMA,profile=None):
    from . import definition_checkpoint as dc
    # These optional proofs bind the prior source encoding. Neither admission
    # nor semantic projection may refresh their hashes. The importer/publisher
    # independently rederives native boundary proofs for the final records.
    for group in ('source_expression_ownership','source_record_views','source_routine_inputs'):
        if group=='source_routine_inputs' and document.get(group):
            from .definition_routine_inputs import REGION_SCHEMA,validate_call_contexts
            if all(v.get('schema')==REGION_SCHEMA for v in document[group]):
                validate_call_contexts(document);continue
        if document.get(group):raise ValueError('active source views need canonical producer integration; retain broad representation')
    result=copy.deepcopy(document)
    for group in ('source_type_inputs','source_routine_boundaries','source_scope_epoch','record_projection_inputs','source_policy_inputs'):
        result.pop(group,None)
    result['source_globals']=encoded['globals']
    result['source_globals'].pop('identifier_contract',None)
    for index,row in enumerate(result['source_globals']['labels']):
        row.pop('identifier_definition',None);row['source_symbol_row']=index
    if schema==SCHEMA:
        for index,row in enumerate(result['source_globals']['expressions']):row['source_symbol_row']=index
    result['source_globals']['symbol_program']={'schema':schema,'owner':'self','namespace':'source-global',
        'symbols':encoded['symbols'],'uses':encoded['uses'],
        'policy_binding':{'schema':'source-policy-keys-v1','fields':{k:dc.sha(dc.canonical(v)) for k,v in document['policy'].items() if k!='entry_comments'}}}
    if schema==SCHEMA:
        result['source_globals']['symbol_program']=claim_declarations(result['source_globals']['symbol_program'],result['source_globals']['declarations'])
    iterator=iter(enumerate(encoded['instructions']))
    for row in result['source_selections']:
        row.pop('identifier_contribution',None)
        if row['kind']=='instruction':
            index,definition=next(iterator)
            if (definition['source_section_index'],definition['source_offset'],definition['source_size'])!=(row['section_index'],row['source_offset'],row['source_size']):
                raise ValueError('native source-site output identity differs')
            row['instruction_definition']=definition;row['source_symbol_row']=index
    if next(iterator,None) is not None:raise ValueError('native instruction record count differs')
    if profile is not None:profile.update(encoded['work'])
    return _seal(result)


def require_numeric_bodies(dll,program,document):
    from . import source_definition_records as sr
    for unit in document['source_selections']:
        if unit['kind']!='bytes':continue
        sr.require_control_output_ownership(document)
        body=dll.m68k_render_source_numeric_body_contract
        body.argtypes=[C.POINTER(sr.Program),C.c_uint32,C.c_uint32];body.restype=C.c_int
        if body(C.byref(program),unit['source_offset'],unit['source_size']):
            raise ValueError('owned numeric body has an unsupported source consumer')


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
    require_numeric_bodies(dll,program,document)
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


def complete_accepted_restore(base,changes,removed,prior):
    """A complete known v3 checkpoint inverse needs no new source planning.

    This is not a selective semantic shortcut. Every primary difference except
    notes/comments must equal the accepted prior root; other compositions still
    need the normal producer/proof. Actual reintroduced objects are authenticated
    by ScopedComponentUpdate's existing write/read set and final byte guard.
    """
    if prior is None or GROUP not in prior.manifest['groups'] or GROUP not in base.manifest['groups']:return False
    if prior.store.root!=base.store.root or prior.manifest['header']!=base.manifest['header']:
        raise ValueError('accepted inverse owner/input differs')
    if any(owner.manifest['groups'][GROUP]['header']['schema']!=SCHEMA for owner in (base,prior)):
        return False
    from .source_definition_records import require_accepted_owner
    require_accepted_owner(base);require_accepted_owner(prior)
    require_header(base.manifest['groups'][GROUP]);require_header(prior.manifest['groups'][GROUP])
    current,old=base.manifest['groups'],prior.manifest['groups']
    names=current.changed_keys(old) if hasattr(current,'changed_keys') else current.keys()|old.keys()
    for name in set(names)|set(changes)|set(removed):
        if name in {'policy/entry_comments','review_notes'}:continue
        proposed=None if name in removed else changes.get(name,current.get(name))
        if proposed!=old.get(name):return False
    return True


def validate_changes(base, changes, removed, *, restore_prior=None, proof=None, protection=None):
    """Closed representation check at the existing atomic component boundary.

    Except for the selected names-only certificate, this materializes the whole
    source program. It grants no bounded semantic permission or cache bypass.
    """
    marker='source_globals/symbol_program'
    touched=set(changes)|set(removed)
    # A primary region is an emitter input, including inherited source views.
    # It is no longer an optional analysis observation that can be replaced
    # while unchanged relative aliases silently retain their old meaning.
    unit_names=[name for name in touched if name.startswith('source_routine_boundaries/')
        and (base.manifest['groups'].get(name,{}).get('contribution_schema') or changes.get(name,{}).get('contribution_schema'))]
    if not unit_names and not any(n.startswith(('source_globals/','source_presentation/','definitions/')) or n=='source_selections' or (n.startswith('policy/') and n!='policy/entry_comments') for n in touched):return
    if marker not in base.manifest['groups'] and marker not in changes:return
    LOADED_SOURCE.require_current()
    if proof is not None:
        if type(proof) is not _SelectedSourceProof:raise ValueError('unknown selected canonical proof')
        proof.require(base,changes,removed,protection)
        return
    if complete_accepted_restore(base,changes,removed,restore_prior):return
    if not unit_names and partition_delta(base,changes,removed,restore_prior=restore_prior):return
    if marker in removed:
        if restore_prior is None or restore_prior.store.root!=base.store.root or restore_prior.manifest['header']!=base.manifest['header']:
            raise ValueError('canonical source requires explicit validated re-admission')
        for name in base.manifest['groups'].keys()|changes.keys()|restore_prior.manifest['groups'].keys():
            if not(name.startswith('source_globals/') or name=='source_selections'):continue
            proposed=None if name in removed else changes.get(name,base.manifest['groups'].get(name))
            if proposed!=restore_prior.manifest['groups'].get(name):raise ValueError('canonical inverse differs from prior source program')
        return
    document=base.document()
    from .definition_components import ProposedReferences
    references=ProposedReferences(base,changes)
    for name in removed:
        path=base.manifest['groups'][name]['path']
        cursor=document
        for p in path[:-1]:cursor=cursor[p]
        cursor.pop(path[-1],None)
    projections=dict(changes)
    for key in unit_names:
        previous=base.manifest['groups'].get(key,{})
        proposed=changes.get(key,{})
        for group in (previous,proposed):
            if not group.get('contribution_schema'):continue
            record=base._chunk(key,group['object'])
            for family in record.get('accepted_contribution',{}).get('outputs',{}):
                if family not in projections:projections[family]=references.manifest['groups'][family]
    for name,group in projections.items():
        if not(group['path'][0] in ('source_globals','source_selections','source_presentation','policy','definitions')):continue
        if '/'.join(group['path'])!=name:raise ValueError('canonical source component path differs')
        cursor=document
        for p in group['path'][:-1]:cursor=cursor.setdefault(p,{})
        cursor[group['path'][-1]]=copy.deepcopy(references._borrow_value(name,group=group))
    if not present(document):raise ValueError('canonical source program missing')
    from .definition_policy_records import project_document
    project_document(base,document,groups=base.manifest['groups'].changed(changes,removed))
    validate(document,base.raw)


GROUP='source_globals/symbol_program'
FORMAT='source-symbol-components-v2'
FORMATS={FORMAT,'source-symbol-components-v1'}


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
    for use in value['uses']:owners.setdefault(use_key(use['kind'],use['row']),[]).append(use)
    for key,uses in owners.items():chunks[key]={**put(uses),'count':len(uses)}
    return {'path':['source_globals','symbol_program'],'kind':'symbol-program','format':FORMAT,
        'header':header,'symbol_count':len(value['symbols']),'use_count':len(value['uses']),
        'count':len(value['symbols'])+len(value['uses']),'chunks':chunks}


def declaration_migration(current):
    """One-time checked encoding conversion on the existing metadata route.

    Materialization/full native resolution belong to this explicit transition,
    never normal reopen or local saves. Native meaning and existing semantic
    proof identities must stay equal; no discovery or proof refresh is allowed.
    """
    from . import definition_components as cc
    group=current.manifest['groups'].get(GROUP)
    if group is None or group.get('header',{}).get('declaration_identity')==DECLARATION_IDENTITY:return {}
    if group['header'].get('schema')!=SCHEMA:return {}
    document=current.document();program=document['source_globals']['symbol_program']
    upgraded=claim_declarations(program,document['source_globals']['declarations'])
    if upgraded is program:return {}
    before=resolved(document)
    candidate=copy.deepcopy(document);candidate['source_globals']['symbol_program']=upgraded
    validate(candidate,current.raw)
    after=resolved(candidate)
    if any(before[k]!=after[k] for k in ('source_globals','source_selections','source_presentation')):
        raise ValueError('declaration identity migration changes native source meaning')
    # The full DTO has logical policy fields. Persist the already authenticated
    # primary policy binding; the metadata migration binds any simultaneous
    # policy encoding conversion at the same existing atomic root.
    upgraded={**upgraded,'policy_binding':copy.deepcopy(group['header']['policy_binding'])}
    return {GROUP:cc._group(current.store.root,['source_globals','symbol_program'],upgraded)}

def materialize(current, group):
    LOADED_SOURCE.require_current()
    require_header(group)
    if group.get('format') not in FORMATS:raise ValueError('canonical symbol components need admission')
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
        if len(rows)!=descriptor['count'] or any(key!=use_key(r['kind'],r['row']) for r in rows):
            raise ValueError('canonical source use ownership differs')
        uses.extend(copy.deepcopy(rows));seen+=1
    if len(uses)!=group['use_count'] or len(chunks)!=2*len(symbols)+seen:
        raise ValueError('canonical source contribution omitted or added')
    return {**copy.deepcopy(group['header']),'symbols':symbols,
            'uses':sorted(uses,key=lambda u:(u['kind'],u['row'],u['field'],u['operand']))}



def require_header(group):
    header=group.get('header',{});schema=header.get('schema')
    policy='policy_sha256' if schema==LEGACY_SCHEMA else 'policy_binding'
    if (schema not in (SCHEMA,PREVIOUS_SCHEMA,LEGACY_SCHEMA) or
        set(header)!={'schema','owner','namespace',policy}|({'declaration_identity'} if 'declaration_identity' in header else set()) or
        header['owner']!='self' or header['namespace']!='source-global'):
        raise ValueError('incompatible canonical source owner/namespace/schema')
    if header.get('declaration_identity') not in (None,DECLARATION_IDENTITY):raise ValueError('incompatible declaration identity')

def read_symbol(current,index,*,group=None):
    LOADED_SOURCE.require_current()
    group=current.manifest['groups'][GROUP] if group is None else group
    if group.get('format') not in FORMATS:raise ValueError('canonical symbol components need admission')
    descriptor=group['chunks'][f's:{index:08x}'];rows=current._chunk(GROUP,descriptor)
    if descriptor.get('symbol')!=index or len(rows)!=1:raise ValueError('canonical symbol identity differs')
    symbol=rows[0]
    if group['chunks'].get('n:'+symbol['name'])!=descriptor:
        raise ValueError('canonical namespace alias differs')
    return copy.deepcopy(symbol)


def owned_uses(current,kind,row):
    LOADED_SOURCE.require_current()
    group=current.manifest['groups'][GROUP]
    require_header(group)
    if group.get('format') not in FORMATS:raise ValueError('canonical source uses need admission')
    descriptor=group['chunks'].get(use_key(kind,row))
    if descriptor is None:return []
    uses=current._chunk(GROUP,descriptor)
    if len(uses)!=descriptor['count'] or any(u['kind']!=kind or u['row']!=row for u in uses):
        raise ValueError('canonical use record differs')
    return copy.deepcopy(uses)


def selected(current,kind,row,*,instruction=None,label=None,expression=None,declaration=None,replacement=None,source_reference=None):
    """Same native slot resolver on an authenticated source record, no planner."""
    LOADED_SOURCE.require_current()
    from . import source_definition_records as sr,definition_checkpoint as dc
    if kind==2 and current.manifest['groups'][GROUP]['header'].get('declaration_identity')==DECLARATION_IDENTITY:
        if declaration is None:raise ValueError('declaration source claim is required')
        row=declaration_key(declaration)
    from .definition_region_storage import contribution_reference,contribution_uses
    uses=(contribution_uses(current,source_reference,kind,row) if contribution_reference(source_reference) else owned_uses(current,kind,row))
    ids=sorted({u['symbol'] for u in uses})
    definitions=[(replacement[i] if replacement and i in replacement else read_symbol(current,i)) for i in ids]
    if declaration is not None:
        # The existing native resolver checks declaration ownership in its
        # supplied array's coordinates; preserve semantic type/field identity.
        definitions=[(_native_symbol(value) if 'declaration_key' in value else {**value,'declaration_ordinal':0}) if value['origin']==2 else value for value in definitions]
    local={index:n for n,index in enumerate(ids)}
    refs=[{**u,'row':0,'symbol':local[u['symbol']]} for u in uses]
    symbols=(Symbol*len(definitions))(*(sr._record(Symbol,_native_symbol(r)) for r in definitions))
    references=(Use*len(refs))(*(sr._record(Use,r) for r in refs))
    labels=(sr.Label*1)(sr._record(sr.Label,label)) if label is not None else (sr.Label*0)()
    ins=(sr.Instruction*1)(sr.instruction(instruction,_unresolved_symbols=True)) if instruction is not None else (sr.Instruction*0)()
    expressions=(sr.Expression*1)(sr._record(sr.Expression,expression)) if expression is not None else (sr.Expression*0)()
    declarations=(sr.Declaration*1)(sr._record(sr.Declaration,declaration)) if declaration is not None else (sr.Declaration*0)()
    globals_=sr.Globals();globals_.labels=labels;globals_.label_count=len(labels);globals_.expressions=expressions;globals_.expression_count=len(expressions);globals_.declarations=declarations;globals_.declaration_count=len(declarations)
    dll=dc.cb._platform_file_dll(dc.ROOT)
    function=dll.m68k_render_source_symbol_slots_resolve
    function.argtypes=[C.POINTER(sr.Globals),C.POINTER(sr.Instruction),C.c_size_t,C.POINTER(Symbol),C.c_size_t,C.POINTER(Use),C.c_size_t]
    function.restype=C.c_int
    if function(C.byref(globals_),ins,len(ins),symbols,len(symbols),references,len(references)):
        raise ValueError('canonical selected source binding refused')
    if label is not None:
        return {'name':labels[0].name.decode(),'storage_name':labels[0].storage_name.decode()}
    if expression is not None or declaration is not None:
        output=C.c_void_p();encode=dll.m68k_render_source_program_json_alloc
        encode.argtypes=[C.POINTER(sr.Globals),C.POINTER(sr.Instruction),C.c_size_t,C.POINTER(C.c_void_p)];encode.restype=C.c_int
        try:
            if encode(C.byref(globals_),ins,len(ins),C.byref(output)) or not output.value:raise ValueError('canonical expression DTO refused')
            return json.loads(C.string_at(output))['globals']['declarations' if declaration is not None else 'expressions'][0]
        finally:
            if output.value:dll.platform_file_free_text(output)
    output=C.c_void_p();encode=dll.m68k_render_instruction_definition_json_alloc
    encode.argtypes=[C.POINTER(sr.Instruction),C.POINTER(C.c_void_p)];encode.restype=C.c_int
    try:
        if encode(C.byref(ins[0]),C.byref(output)) or not output.value:raise ValueError('canonical instruction DTO refused')
        return json.loads(C.string_at(output))
    finally:
        if output.value:dll.platform_file_free_text(output)



def bind_instruction_slice(current,units,dll):
    """One borrowed native instruction array; no per-record C/JSON adapter."""
    from . import source_definition_records as sr
    require_header(current.manifest['groups'][GROUP]);LOADED_SOURCE.require_current()
    positions={u['source_symbol_row']:n for n,u in enumerate(units)}
    if len(positions)!=len(units):raise ValueError('ambiguous source instruction ownership')
    uses=[{**use,'row':n} for n,unit in enumerate(units) for use in owned_uses(current,4,unit['source_symbol_row'])]
    ids=sorted({u['symbol'] for u in uses});local={value:n for n,value in enumerate(ids)}
    definitions=(Symbol*len(ids))(*(sr._record(Symbol,_native_symbol(read_symbol(current,index))) for index in ids))
    refs=(Use*len(uses))(*(sr._record(Use,{**use,'symbol':local[use['symbol']]}) for use in uses))
    instructions=(sr.Instruction*len(units))(*(sr.instruction(u['instruction_definition'],_unresolved_symbols=True) for u in units))
    globals_=sr.Globals();function=dll.m68k_render_source_symbol_slots_resolve
    function.argtypes=[C.POINTER(sr.Globals),C.POINTER(sr.Instruction),C.c_size_t,C.POINTER(Symbol),C.c_size_t,C.POINTER(Use),C.c_size_t];function.restype=C.c_int
    if function(C.byref(globals_),instructions,len(units),definitions,len(ids),refs,len(uses)):
        raise ValueError('canonical source slice binding refused')
    return instructions,(instructions,definitions,refs,globals_)

def policy(current,changes=None):
    result={}
    groups=current.manifest['groups']
    names=groups.selected_names(lambda name:name.startswith('policy/')) if hasattr(groups,'selected_names') else (name for name in groups if name.startswith('policy/'))
    for name in names:result[name.split('/',1)[1]]=current.value(name)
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
    from .definition_components import PAGE
    from .definition_group_index import MetadataMap
    group=current.manifest['groups']['source_selections'];chunks=group['chunks']
    if not isinstance(chunks,MetadataMap):raise ValueError('canonical source needs indexed selections')
    descriptor=chunks.floor(f'00000000:{offset//group.get("page_size",PAGE):08x}')
    rows=[] if descriptor is None else current._chunk('source_selections',descriptor)
    matches=[(ordinal,row) for ordinal,row in rows if row['section_index']==0 and row['source_offset']==offset]
    if len(matches)!=1:raise ValueError('canonical source owner is not an exact boundary')
    return group,descriptor,rows,matches[0]


def _code_label_context(current,label,symbol,policy):
    """One physical code declaration, never an entry/reachability decision."""
    from .source_definition_records import require_accepted_owner
    require_accepted_owner(current)
    offset=symbol['offset']
    units,descriptor,rows,(_,unit)=source_unit_at(current,offset)
    if unit['kind']!='instruction':raise ValueError('canonical code rename requires an accepted instruction boundary')
    claims=[r for r in policy.get('seeded_code_labels',[]) if r.get('hunk',0)==0 and r.get('addr')==offset]
    if len(claims)!=1 or claims[0].get('name')!=symbol['name']:
        raise ValueError('canonical code rename requires one authored code label')
    if claims[0].get('comment'):
        raise ValueError('canonical code label comment projection requires wider reconciliation')
    if (policy_rows_at(current,'seeded_code_entrypoints',offset) or
            any(r.get('hunk',0)==0 and r['addr']<=offset<(r.get('end') or r['addr']+1) for r in policy.get('seeded_entities',[]))):
        raise ValueError('canonical code rename has competing entry/data ownership; wider reconciliation required')
    if label.get('has_storage_label') or any(r['addr']==label.get('runtime_address') for r in policy.get('absolute_code_labels',[])):
        raise ValueError('canonical code rename has runtime/storage alias ownership; wider reconciliation required')
    key=f'00000000:{offset//units.get("page_size",256):08x}'
    return key,descriptor


def partition_delta(base,changes,removed,*,restore_prior=None):
    """Certify the closed names-only delta; never infer wider semantics.

    Reference-slot objects are unchanged. Their namespace/ID aliases and one
    authored policy claim change atomically through the same publisher. Data
    updates its owned annotation; code retains its accepted instruction cell.
    Certified policy-key identities retain absence and publication conflicts.
    """
    LOADED_SOURCE.require_current()
    from . import definition_components as cc,definition_checkpoint as dc
    if removed or GROUP not in changes:return False
    old=base.manifest['groups'].get(GROUP);new=changes[GROUP]
    if not old or old.get('format') not in FORMATS or new.get('format') not in FORMATS:return False
    if set(changes)-{GROUP,'policy/seeded_entities','policy/seeded_code_labels','source_selections'}:return False
    families=[family for family in ('seeded_entities','seeded_code_labels') if 'policy/'+family in changes]
    if len(families)!=1:return False
    family=families[0]
    if {k:v for k,v in old.items() if k not in ('chunks','header')}!={k:v for k,v in new.items() if k not in ('chunks','header')}:return False
    if {k:v for k,v in old['header'].items() if k not in ('policy_sha256','policy_binding')}!={k:v for k,v in new['header'].items() if k not in ('policy_sha256','policy_binding')}:return False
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
    scoped=policy_inputs(base,changes=changes)
    old_policy=scoped.before;new_policy=scoped.values
    old_entities=old_policy.get(family,[]);new_entities=new_policy.get(family,[])
    if len(old_entities)!=len(new_entities):return False
    changes_in_policy=[]
    for ordinal,(a,b) in enumerate(zip(old_entities,new_entities,strict=True)):
        if a!=b:
            if a.get('addr')!=before['offset'] or a.get('name')!=before['name'] or b.get('name')!=after['name']:return False
            if family=='seeded_code_labels':
                # The existing projector also updates authorship provenance.
                # Certify its exact result, never ignore arbitrary extra fields.
                from dataclasses import asdict
                from amiga_reversing.disasm.effective_metadata import _manual_label_to_code_label
                projected=_manual_label_to_code_label({'hunk':0,'addr':before['offset'],'name':after['name'],
                    'scope':'global','comment':a.get('comment'),'_current_definition_intent':True,
                    'label_id':'current_definition:'+base.revision})
                restoring=(restore_prior is not None and restore_prior.store.root==base.store.root and
                    restore_prior.manifest['header']==base.manifest['header'] and
                    all(changes.get(n)==restore_prior.manifest['groups'].get(n) for n in (GROUP,'policy/'+family)))
                if b!=json.loads(dc.canonical(asdict(projected))) and not restoring:return False
            elif {k:v for k,v in a.items() if k!='name'}!={k:v for k,v in b.items() if k!='name'}:return False
            changes_in_policy.append(ordinal)
    if len(changes_in_policy)!=1:return False
    if policy_header(old['header'],new_policy)!=new['header']:
        raise ValueError('canonical namespace policy binding differs')
    if family=='seeded_code_labels':
        if 'source_selections' in changes:return False
        _code_label_context(base,label,before,old_policy)
        return True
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
        scoped=policy_inputs(current)
        if scoped.whole and group['header'].get('schema')==SCHEMA:
            raise WiderPolicyInputs('wider accepted-source reconciliation required for policy bounds')
        before=scoped.values
        units,old_descriptor,rows,(ordinal,unit)=source_unit_at(current,offset)
        code=unit['kind']=='instruction';guard=None
        family='seeded_code_labels' if code else 'seeded_entities'
        matches=[r for r in before.get(family,[]) if r.get('hunk',0)==0 and r.get('addr')==offset and r.get('name')==symbol['name']]
        if len(matches)!=1:raise ValueError('canonical rename requires one authored '+('code label' if code else 'data owner'))
        if code:
            # Software metadata ABI, not an ISA rule: the existing native
            # append_metadata_seeded_code_label_local parser uses name[64].
            if not name.isascii() or len(name)>=64:
                raise ValueError('canonical code name exceeds the native metadata codec; wider producer required')
            cell,cell_descriptor=_code_label_context(current,label,symbol,before)
            scoped.expected['policy/seeded_code_entrypoints']=current.manifest['groups'].get('policy/seeded_code_entrypoints')
            def guard(_base,live):
                if live.manifest['groups']['source_selections']['chunks'].get(cell)!=cell_descriptor:
                    raise cc.DefinitionDependencyConflict(['code label source boundary'])
            guard.publication_inputs=('canonical-code-label-boundary-v1',cell,cell_descriptor)
        fields=reduce_definition_label_intent(directory,scoped.metadata,payload,
            binary_source=source,intent_identity='current_definition:'+current.revision,
            policy_scope=None if scoped.whole else scoped)
        after={**before,**fields}
        if set(fields)!={family}:raise ValueError('canonical rename requires wider policy ownership')
        descriptor={**cc._put(current.store.root,[replacement]),'symbol':index,'count':1}
        new={**group,'header':policy_header(group['header'],after),
            'chunks':group['chunks'].changed({f's:{index:08x}':descriptor,'n:'+name:descriptor},removed=['n:'+symbol['name']])}
        if not code and (unit['kind']!='structured_data' or unit.get('selected_owner',{}).get('label')!=symbol['name']):
            raise ValueError('canonical data annotation ownership differs')
        changes={GROUP:new,'policy/'+family:cc._group(current.store.root,['policy',family],after[family])}
        if not code:
            new_rows=copy.deepcopy(rows)
            for position,row in new_rows:
                if position==ordinal:row['selected_owner']['label']=name
            key=f'00000000:{offset//units.get("page_size",256):08x}'
            changes['source_selections']={**units,'chunks':units['chunks'].changed({key:{**old_descriptor,**cc._put(current.store.root,new_rows)}})}
        expected=dict(scoped.expected)
        expected.update({GROUP:group,'source_globals/labels':current.manifest['groups']['source_globals/labels']})
        if not code:expected['source_selections']=units
        proof=None
        if code:
            if not partition_delta(current,changes,()):
                raise ValueError('wider code-name reconciliation: incomplete accepted ownership')
            proof=_SelectedSourceProof(current,changes,expected,guard)
        changed=cc.ScopedComponentUpdate(current,changes,expected,objects=access,reconcile=guard,_source_proof=proof).commit()
    profile={'scope':'canonical source definition replacement; certified policy keys' if not scoped.whole else 'canonical source definition replacement; wider policy fallback',
        'ordinary_work':{'whole_owner_document_materialized':False,'whole_policy_materialized':scoped.whole,
            'materialized_definition_rows':0,
            'top_level_policy_rows_materialized':sum(len(v) if isinstance(v,list) else 1 for v in before.values()),
            'policy_keys_certified':sorted(scoped.expected),
            'source_selections_replanned':0,'accepted_cfg_input_instructions':0,'accepted_cfg_input_bytes':0,
            'distinct_semantic_owners_reopened':1,
            'counter_limits':'Definition rows count whole-document materialization only; policy rows are top-level values, not allocator or nested-field counts.'}}
    pending['reconciliation']=profile
    changed.commit_profile['reconciliation']=profile
    changed.commit_profile['canonical_symbol_replacement']=True
    changed.intent_details=[]
    return changed


class WiderPolicyInputs(ValueError):
    pass


class PolicyInputs:
    """Authenticated, complete declared input set for the shared reducer."""
    def __init__(self,values,before,expected,identities,*,whole=False):
        from amiga_reversing.disasm.target_metadata import TargetMetadata
        self.values,self.before,self.expected,self.identities=values,before,expected,identities
        defaults={'entry_register_seeds':[], 'bootblock':None, 'resident':None,
            'library':None, 'custom_structs':[], 'rsset_layout_regions':[]}
        self.metadata=TargetMetadata.from_dict({**defaults,**values});self.whole=whole

    def require(self,keys,metadata):
        from .definition_checkpoint import canonical,sha
        if set(self.identities)!=set(keys) or metadata!=self.metadata:
            raise ValueError('incomplete certified label policy dependencies')
        for key in keys:
            actual=sha(canonical(self.values[key])) if key in self.values else None
            if self.identities[key]!=actual:
                raise ValueError('certified label policy dependency changed')


def read_policy_key(current,key,group=None):
    """One authenticated key, including a negative lookup at the same root."""
    name='policy/'+key
    descriptor=current.manifest['groups'].get(name) if group is None else group
    if descriptor is None:return None,False
    return copy.deepcopy(current._borrow_value(name,group=descriptor)),True


def policy_inputs(current,*,changes=None):
    from amiga_reversing.disasm.effective_metadata import LABEL_DATA_POLICY_KEYS,LABEL_DATA_POLICY_EMPTY
    from .definition_checkpoint import canonical,sha
    header=current.manifest['groups'][GROUP]['header'];binding=header.get('policy_binding')
    from .definition_policy_records import BINDING
    if header.get('schema') not in (SCHEMA,PREVIOUS_SCHEMA) or not binding or binding.get('schema') not in ('source-policy-keys-v1',BINDING):
        before=policy(current);after=policy(current,changes) if changes else before
        expected={n:current.manifest['groups'][n] for n in current.manifest['groups'] if n.startswith('policy/') and n!='policy/entry_comments'}
        return PolicyInputs(after,before,expected,{},whole=True)
    before={};after={};expected={};identities={}
    for key in LABEL_DATA_POLICY_KEYS:
        name='policy/'+key;expected[name]=current.manifest['groups'].get(name)
        value,present=read_policy_key(current,key)
        actual=sha(canonical(value)) if present else None
        if actual!=binding['fields'].get(key):raise ValueError('certified policy dependency omitted or stale: '+key)
        if present:before[key]=value
        if changes and name in changes:
            value,present=read_policy_key(current,key,group=changes[name])
        if present:after[key]=value
        identities[key]=sha(canonical(value)) if present else None
    if any(before.get(key) for key in LABEL_DATA_POLICY_EMPTY):
        # The existing reducer may expand/suppress imported owners here. Keep
        # its complete context rather than guessing an incomplete read set.
        before=policy(current);after=policy(current,changes) if changes else before
        expected={n:current.manifest['groups'][n] for n in current.manifest['groups'] if n.startswith('policy/') and n!='policy/entry_comments'}
        return PolicyInputs(after,before,expected,{},whole=True)
    return PolicyInputs(after,before,expected,identities)


def policy_header(header,values):
    """Patch only present keys; unchanged digests retain their exact identity."""
    from .definition_checkpoint import canonical,sha
    result=copy.deepcopy(header)
    if header.get('schema')==LEGACY_SCHEMA:
        result['policy_sha256']=sha(canonical({k:v for k,v in values.items() if k!='entry_comments'}))
    else:
        fields=result['policy_binding']['fields']
        for key,value in values.items():
            if key!='entry_comments':
                from .definition_policy_records import FAMILIES,BINDING
                if result['policy_binding']['schema']==BINDING and key in FAMILIES:raise ValueError('primary policy update requires changed keyed group')
                fields[key]=sha(canonical(value))
    return result


def policy_rows_at(current,key,offset):
    """Use the existing address partition for label-context comment reads."""
    from .definition_components import PAGE
    name='policy/'+key;group=current.manifest['groups'].get(name)
    if group is None:return []
    from .definition_group_index import POINT_SCHEMA
    if group.get('point_schema')==POINT_SCHEMA and (group['count']==0 or
            not group['point_start']<=offset<group['point_end']):return []
    if group['kind']=='paged-list' and group.get('scope_keys')!='name':
        descriptor=group['chunks'].get(f'00000000:{offset//group.get("page_size",PAGE):08x}')
        if descriptor is None or not descriptor['start']<=offset<descriptor['end']:return []
        rows=[row for _,row in current._chunk(name,descriptor)]
    else:rows=current.value(name)
    return [row for row in rows if row.get('hunk') in (None,0) and row.get('addr')==offset]


def code_policy_binding(current):
    """Authenticate the declaration-name policy before ignoring its spelling."""
    from .definition_checkpoint import canonical,sha
    group=current.manifest['groups'][GROUP]
    value,present_=read_policy_key(current,'seeded_code_labels')
    header=group['header']
    if header.get('schema') not in (SCHEMA,PREVIOUS_SCHEMA) or header.get('policy_binding',{}).get('fields',{}).get('seeded_code_labels')!=(sha(canonical(value)) if present_ else None):
        raise ValueError('canonical source code-label policy changed')


def selected_field_preflight(current,intents,old=None,new=None):
    """Closed producer grammar, not a guessed absence of external consumers."""
    from .definition_type_scopes import WiderAnalysisRequired
    LOADED_SOURCE.require_current()
    if len(intents)!=1 or intents[0][0]!='target.custom_struct_field.rename':
        raise WiderAnalysisRequired('canonical selected output supports field rename only')
    from .source_definition_records import require_accepted_owner
    require_accepted_owner(current)
    if current.manifest['groups'][GROUP]['header'].get('schema')!=SCHEMA:
        raise WiderAnalysisRequired('legacy canonical policy binding requires wider reconciliation')
    if current.manifest['groups'][GROUP]['header'].get('declaration_identity')!=DECLARATION_IDENTITY:
        raise WiderAnalysisRequired('stable declaration claims require checked identity admission')
    allowed={'target_type','seeded_code_labels','seeded_code_entrypoints','seeded_entities',
             'entry_register_seeds','custom_structs','entry_comments','execution_views'}
    # An accepted entry proof binds the unchanged call declarations. This does
    # not permit an effect edit or infer their unknown memory domain.
    if 'source_routine_inputs' in current.manifest['groups']:allowed.add('function_summaries')
    for name in current.manifest['groups'].selected_names(lambda n:n.startswith('policy/')):
        if name.removeprefix('policy/') not in allowed and current._borrow_value(name):
            raise WiderAnalysisRequired('retained/alias producer requires wider canonical reconciliation: '+name)
    views=current._borrow_value('policy/execution_views') if 'policy/execution_views' in current.manifest['groups'] else []
    extent=(0,len(current.raw),current.manifest['header']['context']['load_address'])
    if len(views)>1 or any((r['source_start'],r['source_end'],r['base_addr'])!=extent or r.get('runtime_view_provenance') not in (None,'configured') for r in views):
        raise WiderAnalysisRequired('canonical selected runtime view requires wider reconciliation')
    code_policy_binding(current)
    from .definition_checkpoint import canonical,sha
    binding=current.manifest['groups'][GROUP]['header']['policy_binding']['fields']
    from . import definition_policy_records as records
    for field in ('custom_structs','entry_register_seeds'):
        if records.require(current,[field]):continue
        value,present_=read_policy_key(current,field)
        if binding.get(field)!=(sha(canonical(value)) if present_ else None):
            raise ValueError('canonical source policy changed: '+field)
    if old is not None:
        def geometry(rows):
            rows=copy.deepcopy(rows)
            for r in rows:
                r.pop('source',None);r.pop('citation',None)
                for f in r.get('fields',[]):f.pop('name',None)
            return rows
        if geometry(old)!=geometry(new):raise WiderAnalysisRequired('canonical field geometry changed')


class _SelectedSourceProof:
    """Request-local native result, never persisted authority or a cache."""
    def __init__(self,current,changes,expected,guard):
        from .definition_components import _publication_identity
        from .definition_resources import current as frame
        self.frame=frame()
        self.protection=(_publication_identity(expected),guard,_publication_identity(guard.publication_inputs))
        self.subject=(str(current.store.root),current.revision,_publication_identity(current.manifest['header']))
        self.changes=_publication_identity(changes)
    def require(self,current,changes,removed,protection):
        from .definition_components import _publication_identity
        from .definition_resources import current as frame
        expected,guard=protection
        if self.frame is None or frame() is not self.frame or self.protection!=(_publication_identity(expected),guard,_publication_identity(getattr(guard,"publication_inputs",None))):
            raise ValueError("selected canonical publication protection changed")
        if removed or self.subject!=(str(current.store.root),current.revision,_publication_identity(current.manifest['header'])) or self.changes!=_publication_identity(changes):
            raise ValueError('selected canonical native output changed before publication')


def _selected_native(globals_,units,dll,*,binding,definitions=None):
    """Same owner-qualified producer input as full accepted source capture."""
    from . import source_definition_records as sr
    g,keep=sr.borrow_source_globals(globals_)
    ins=definitions if definitions is not None else (sr.Instruction*len(units))(*(sr.instruction(r['instruction_definition']) for r in units))
    return sr.AcceptedProgramInput(binding,g,ins,len(ins),(*keep,ins)).capture(dll)


def save_selected_field(current,old,new,bd,ad,be,ae,updates,guard,objects,pending,comments,nodes,visits,decodes,materializations,began):
    """Publish native-proved equal canonical topology, changing one nominal name.

    No append/retraction or external imports are certified by this slice. The
    accepted scalar lookup proof covers instruction consumers; other authored
    expression, alias and storage producer families are explicitly absent.
    """
    import time
    from . import definition_components as cc,definition_type_scopes as scopes,definition_checkpoint as dc,definition_routine_inputs as routines
    from .definition_type_scopes import WiderAnalysisRequired
    if comments:raise WiderAnalysisRequired('canonical selected mixed comment batch not qualified')
    if len(old)!=1 or len(new)!=1:raise WiderAnalysisRequired('canonical selected field requires one type')
    offsets=sorted(updates);roots=sorted({r['start'] for r in current.value(scopes.PREFIX+old[0]['name'])['roots']})
    before_units=[]
    for start in roots:
        root=scopes.boundary(current,start);before_units.extend(routines._units(current,start,root['end']))
    after_units=[updates[o] for o in offsets]
    dll=dc.cb._platform_file_dll(dc.ROOT)
    before=_selected_native({'declarations':bd,'expressions':be},before_units,dll,binding={k:current.manifest['header'][k] for k in ('member','input','context','backend_sha256')})
    after=_selected_native({'declarations':ad,'expressions':ae},after_units,dll,binding={k:current.manifest['header'][k] for k in ('member','input','context','backend_sha256')})
    # Native slot topology and canonical source records must be exactly equal;
    # the changed names live only in their definition records.
    key=lambda r:(r['origin'],r['section'],r['offset'],r['declaration_kind'])
    a={key(s):i for i,s in enumerate(before['symbols'])};b={key(s):i for i,s in enumerate(after['symbols'])}
    if len(a)!=len(before['symbols']) or a.keys()!=b.keys() or before['globals']!=after['globals'] or before['instructions']!=after['instructions']:
        raise WiderAnalysisRequired('canonical selected source topology changed')
    remapped=[{**u,'symbol':a[key(after['symbols'][u['symbol']])]} for u in after['uses']]
    if remapped!=before['uses']:raise WiderAnalysisRequired('canonical selected use topology changed')
    group=current.manifest['groups'][GROUP];changes={};aliases={};removed=[];changed=0;imports={};symbol_reads={}
    decls=current.manifest['groups']['source_globals/declarations']
    for identity,i in a.items():
        local=before['symbols'][i];candidate=after['symbols'][b[identity]]
        if local['origin']!=2:raise WiderAnalysisRequired('canonical selected physical import requires wider reconciliation')
        descriptor=group['chunks'].get('n:'+local['name'])
        if descriptor is None:raise WiderAnalysisRequired('canonical selected nominal import missing')
        index=descriptor['symbol'];symbol=read_symbol(current,index);imports[i]=index
        symbol_reads['n:'+local['name']]=descriptor;symbol_reads[f's:{index:08x}']=descriptor
        if key(symbol)!=identity:raise WiderAnalysisRequired('canonical selected nominal identity differs')
        declaration=before['globals']['declarations'][local['declaration_ordinal']]
        name=f"nominal:{symbol['section']}:{symbol['offset']}:0"
        owned=decls['chunks'].get(name)
        if owned is None or current._chunk('source_globals/declarations',owned)!=[declaration]:
            raise WiderAnalysisRequired('canonical selected declaration owner differs')
        decl_ref=symbol['declaration_key']
        expected_uses=[{**u,'row':decl_ref,'symbol':index} for u in before['uses'] if u['kind']==2 and u['row']==local['declaration_ordinal']]
        if owned_uses(current,2,decl_ref)!=expected_uses:
            raise WiderAnalysisRequired('canonical selected declaration references differ')
        if local['name']==candidate['name']:continue
        target=group['chunks'].get('n:'+candidate['name']);symbol_reads['n:'+candidate['name']]=target
        if target is not None:raise ValueError('canonical namespace collision')
        replacement={**symbol,'name':candidate['name']}
        aliases[f's:{index:08x}']={**descriptor,**cc._put(current.store.root,[replacement])}
        aliases['n:'+candidate['name']]=aliases[f's:{index:08x}'];removed.append('n:'+local['name']);changed+=1
    if changed!=1:raise WiderAnalysisRequired('canonical selected field does not have one nominal definition change')
    # Verify the native baseline at every affected instruction/operand anchor.
    expression_reads={}
    for position,(row,native) in enumerate(zip(before_units,before['instructions'],strict=True)):
        raw=source_unit_at(current,row['source_offset'])[3][1]
        if raw['instruction_definition']!=native:raise WiderAnalysisRequired('canonical selected baseline unit differs')
        expected_uses=[{**u,'row':raw['source_symbol_row'],'symbol':imports[u['symbol']]} for u in before['uses'] if u['kind']==4 and u['row']==position]
        symbol_reads[f"u:00000004:{raw['source_symbol_row']:08x}"]=group['chunks'].get(f"u:00000004:{raw['source_symbol_row']:08x}")
        site=require_region_source_site(current,row)
        expression_reads[f"field:00000000:{row['source_offset']:08x}"]=site
        if owned_uses(current,4,raw['source_symbol_row'])!=expected_uses:
            raise WiderAnalysisRequired('canonical selected instruction references differ')
    # Consume the same admitted source-site identity as region capture. Page
    # ordinals/order vectors are legacy interchange, never output ownership.
    units_by_offset={u['source_offset']:u for u in before_units}
    expr=current.manifest['groups']['source_globals/expressions']
    for position,row in enumerate(before['globals']['expressions']):
        offset=row.get('source_offset',0)
        if row.get('source_section_index',0)!=0 or offset not in units_by_offset:
            raise WiderAnalysisRequired('canonical selected expression escapes owned source')
        desc=require_region_source_site(current,units_by_offset[offset])
        rows=current._chunk('source_globals/expressions',desc)
        hits=[r for r in rows if scopes._expression_key(r)==scopes._expression_key(row)]
        if len(hits)!=1 or {k:v for k,v in hits[0].items() if k!='source_symbol_row'}!=row:
            raise WiderAnalysisRequired('canonical selected expression owner differs')
        ordinal=hits[0].get('source_symbol_row')
        slot=f"{row['kind']}:{row.get('operand_index',0)}"
        if type(ordinal) is not int or desc['source_symbol_rows'].get(slot)!=ordinal:
            raise WiderAnalysisRequired('canonical selected expression identity differs')
        expected_uses=[{**u,'row':ordinal,'symbol':imports[u['symbol']]} for u in before['uses'] if u['kind']==1 and u['row']==position]
        symbol_reads[f'u:00000001:{ordinal:08x}']=group['chunks'].get(f'u:00000001:{ordinal:08x}')
        if owned_uses(current,1,ordinal)!=expected_uses:
            raise WiderAnalysisRequired('canonical selected expression references differ')
    table=current.manifest['groups']['policy/custom_structs'];name=old[0]['name'];desc=table['chunks'][name]
    from . import definition_policy_records as records
    primary=records.require(current,['custom_structs'])
    if primary:
        if records.row(current,'custom_structs',name)!=old[0]:raise WiderAnalysisRequired('canonical selected policy import differs')
        replacement={**desc,**cc._put(current.store.root,[[desc['ordinal'],new[0]]])}
        new_table={**table,'chunks':table['chunks'].changed({name:replacement})}
        types_count=1
    else:
        types,exists=read_policy_key(current,'custom_structs')
        if not exists or types[desc['ordinal']]!=old[0]:raise WiderAnalysisRequired('canonical selected policy import differs')
        types[desc['ordinal']]=new[0]
        new_table=copy.deepcopy(table);new_table['chunks'][name]={**desc,**cc._put(current.store.root,[[desc['ordinal'],new[0]]])}
        types_count=len(types)
    changes['policy/custom_structs']=new_table
    header=records.changed_header(group['header'],changes) if primary else policy_header(group['header'],{'custom_structs':types})
    changes[GROUP]={**group,'header':header,'chunks':group['chunks'].changed(aliases,removed=removed)}
    strict_names=getattr(guard,'strict_names',None)
    if strict_names is None:strict_names=scopes.dependencies(current.manifest['groups'])
    expected={n:current.manifest['groups'][n] for n in strict_names}
    if primary and getattr(guard,'primary_policy_reads',False):
        original_guard=guard
        def source_guard(base,live):
            original_guard(base,live)
            records.require(live)
            actual=live.manifest['groups'][GROUP]['chunks']
            if any(actual.get(key)!=descriptor for key,descriptor in symbol_reads.items()):
                raise cc.DefinitionDependencyConflict(['canonical symbol/namespace dependency'])
            expressions=live.manifest['groups']['source_globals/expressions']
            if (expressions.get('source_site_schema')!=expr.get('source_site_schema') or
                    any(expressions['chunks'].get(key)!=descriptor for key,descriptor in expression_reads.items())):
                raise cc.DefinitionDependencyConflict(['canonical source-site ownership'])
        source_guard.publication_inputs=('keyed-nominal-source-v1',original_guard.publication_inputs,symbol_reads,expression_reads,expr.get('source_site_schema'))
        guard=source_guard
    else:expected[GROUP]=group
    certificate=_SelectedSourceProof(current,changes,expected,guard)
    result=cc.ScopedComponentUpdate(current,changes,expected,objects=objects,
        inventory_ignored={'policy/entry_comments','review_notes'},reconcile=guard,_source_proof=certificate).commit()
    profile={'scope':'closed canonical scalar native output; equal topology','seconds':time.perf_counter()-began,
        'ordinary_work':{'whole_owner_document_materialized':False,'accepted_cfg_input_instructions':nodes,
            'accepted_cfg_input_bytes':sum(r['source_size'] for r in before_units),'definition_materializations':materializations,
            'decoded_instruction_visits':decodes,'native_visits':visits,'source_selections_replanned':len(before_units),
            'distinct_semantic_owners_reopened':1,'policy_type_rows_for_binding':types_count},
        'preserved_proof_records':True,'native_capture_work':[before['work'],after['work']]}
    pending.update(reconciliation=profile,scope=profile['scope']);result.intent_details=[]
    return result


def require_region_source_site(current, unit):
    """Complete-empty is owned evidence; an absent/changed site is not."""
    from .definition_type_scopes import WiderAnalysisRequired
    group = current.manifest['groups']['source_globals/expressions']
    key = f"field:{unit['section_index']:08x}:{unit['source_offset']:08x}"
    descriptor = group['chunks'].get(key)
    if (group.get('source_site_schema') != 'accepted-instruction-source-sites-v1'
            or descriptor is None or descriptor.get('source_site_size') != unit['source_size']
            or set(descriptor.get('source_symbol_rows', {})) != {f'1:{n}' for n in range(4)}):
        raise WiderAnalysisRequired('complete region expression ownership needs admission')
    return descriptor


class SelectedSourceInputs:
    """Operation-owned stable source records and one native binding.

    The input graph is collected in rounds (sites -> uses -> symbols -> alias
    and label/declaration owners). Nothing is inferred or retained globally.
    Full canonical records and the existing native slot resolver remain the
    only spelling/meaning authority. All backing files stay in the final frame.
    """
    def __init__(self,current,units,types,dll,*,owned_units=None,region_keys=()):
        from . import definition_components as cc,definition_type_scopes as scopes
        from . import source_definition_records as sr
        LOADED_SOURCE.require_current()
        self.current=current;self.group=current.manifest['groups'][GROUP];require_header(self.group)
        from .definition_region_storage import AcceptedRegionRecords,CONTRIBUTION_SCHEMA
        self.regions=(tuple(AcceptedRegionRecords(current,key) for key in dict.fromkeys(region_keys)
            if current.manifest['groups'].get(key,{}).get('contribution_schema')==CONTRIBUTION_SCHEMA)
            if self.group.get('region_cells')=='accepted-region-cell-v1' else ())
        self.units=sorted(units,key=lambda r:r['source_offset'])
        self.positions={u['source_symbol_row']:n for n,u in enumerate(self.units)}
        self.by_offset={u['source_offset']:u for u in self.units}
        if len(self.positions)!=len(self.units) or len(self.by_offset)!=len(self.units):raise ValueError('ambiguous selected source identity')
        self.sites={};self.expressions=[];self.uses={};self.use_descriptors={};self.symbols={};self.names={};labels=[]
        expressions=current.manifest['groups']['source_globals/expressions']
        for unit in self.units if owned_units is None else owned_units:
            key=f"field:{unit['section_index']:08x}:{unit['source_offset']:08x}"
            cell=self._region_cell('source_globals/expressions',key)
            d=expressions['chunks'].get(key) if cell is None else cell[0]
            if (expressions.get('source_site_schema')!='accepted-instruction-source-sites-v1' or d is None
                    or d.get('source_site_size')!=unit['source_size'] or set(d.get('source_symbol_rows',{}))!={f'1:{n}' for n in range(4)}):
                raise scopes.WiderAnalysisRequired('complete region expression ownership needs admission')
            self.sites[key]=d;self.expressions.extend(current._chunk('source_globals/expressions',d) if cell is None else cell[1])
        declarations=[];decl_ids=[];table=current.manifest['groups']['source_globals/declarations']
        if self.group['header'].get('declaration_identity')!=DECLARATION_IDENTITY:
            raise scopes.WiderAnalysisRequired('stable declaration claims require checked identity admission')
        type_group=current.manifest['groups']['policy/custom_structs']
        for value in types:
            type_id=type_group['chunks'][value['name']]['ordinal']+1
            for field in [0]+[f['offset']+1 for f in value['fields']]:
                key=f'nominal:{type_id}:{field}:0';d=table['chunks'].get(key)
                if d is None:raise scopes.WiderAnalysisRequired('nominal declaration import missing')
                rows=current._chunk('source_globals/declarations',d)
                claim=f'n:{type_id:08x}:{field:08x}'
                if len(rows)!=1 or declaration_key(rows[0])!=claim:
                    raise ValueError('declaration owner claim differs')
                decl_ids.append(claim);declarations.append(rows[0])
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
                symbol=_native_symbol(symbol,declaration_positions)
            definitions.append(symbol)
        records=[(4,self.units),(1,physical),(3,labels)]
        refs=[]
        for kind,rows in records:
            refs.extend({**u,'row':n,'symbol':local[u['symbol']]} for n,row in enumerate(rows)
                for u in self.uses[(kind,row['source_symbol_row'])])
        refs.extend({**u,'row':n,'symbol':local[u['symbol']]} for n,row in enumerate(decl_ids) for u in self.uses[(2,row)])
        self.ins=(sr.Instruction*len(self.units))(*(sr.instruction(u['instruction_definition'],_unresolved_symbols=True) for u in self.units))
        self.g,self.keep=sr.borrow_source_globals({'labels':labels,'expressions':physical,'declarations':declarations})
        syms=(Symbol*len(definitions))(*(sr._record(Symbol,_native_symbol(r)) for r in definitions))
        uses=(Use*len(refs))(*(sr._record(Use,r) for r in refs))
        function=dll.m68k_render_source_symbol_slots_resolve
        function.argtypes=[C.POINTER(sr.Globals),C.POINTER(sr.Instruction),C.c_size_t,C.POINTER(Symbol),C.c_size_t,C.POINTER(Use),C.c_size_t];function.restype=C.c_int
        if function(C.byref(self.g),self.ins,len(self.units),syms,len(syms),uses,len(uses)):
            raise ValueError('canonical selected input binding refused')
        self.keep=(*self.keep,self.ins,syms,uses);self.physical=physical;self.labels=labels
        self.work={'instructions':len(self.units),'expression_sites':len(self.sites),'use_slots':len(self.uses),
            'symbols':len(self.symbols),'declarations':len(declarations),'declaration_prefix_rows':0,'primary_region_units':len(self.regions),
            'native_slot_resolver_calls':1,'row_json_roundtrips':0,'slice_copy_bytes':0,
            'ffi_owned_bytes':sum(C.sizeof(v) for v in self.keep)}

    def _region_cell(self,family,key):
        found=[v for region in self.regions if (v:=region.cell(family,key)) is not None]
        if len(found)>1:raise ValueError('overlapping accepted region input ownership')
        return found[0] if found else None

    def _read_uses(self,keys):
        for kind,row in sorted(keys-self.uses.keys()):
            cell=self._region_cell(GROUP,use_key(kind,row))
            d=self.group['chunks'].get(use_key(kind,row)) if cell is None else cell[0]
            rows=([] if d is None else self.current._chunk(GROUP,d)) if cell is None else cell[1]
            if d is not None and (len(rows)!=d['count'] or any(u['kind']!=kind or u['row']!=row for u in rows)):
                raise ValueError('canonical use record differs')
            self.uses[kind,row]=rows;self.use_descriptors[kind,row]=d

    def _read_symbols(self,ids):
        for index in sorted(ids-self.symbols.keys()):
            d=self.group['chunks'][f's:{index:08x}'];rows=self.current._chunk(GROUP,d)
            if d.get('symbol')!=index or len(rows)!=1:raise ValueError('canonical symbol identity differs')
            symbol=rows[0]
            if self.group['chunks'].get('n:'+symbol['name'])!=d:raise ValueError('canonical namespace alias differs')
            if symbol['name'] in self.names:raise ValueError('ambiguous canonical namespace')
            self.symbols[index]=symbol;self.names[symbol['name']]=index

    def use_rows(self,kind,row):
        if (kind,row) not in self.uses:raise ValueError('uncollected canonical use owner')
        return self.uses[kind,row]

    def _slice(self,array,positions):
        positions=list(positions);cls=type(array)._type_;n=len(positions)
        if n and positions==list(range(positions[0],positions[0]+n)):
            return (cls*n).from_buffer(array,positions[0]*C.sizeof(cls))
        result=(cls*n)(*(array[p] for p in positions));self.work['slice_copy_bytes']+=C.sizeof(result)
        return result

    def instructions(self,units):
        LOADED_SOURCE.require_current()
        for u in units:
            if self.by_offset.get(u['source_offset'])!=u:raise ValueError('selected source preimage differs')
        return self._slice(self.ins,(self.positions[u['source_symbol_row']] for u in units))

    def globals(self,units):
        LOADED_SOURCE.require_current()
        from . import source_definition_records as sr
        offsets={u['source_offset'] for u in units}
        positions=[n for n,r in enumerate(self.physical) if r['source_offset'] in offsets]
        es=self._slice(self.keep[0],positions)
        ids={u['symbol'] for r in units for u in self.use_rows(4,r['source_symbol_row'])}
        ids.update(u['symbol'] for n in positions for u in self.use_rows(1,self.physical[n]['source_symbol_row']))
        targets={self.symbols[i]['offset'] for i in ids if self.symbols[i]['origin']==1}
        ls=self._slice(self.keep[2],[n for n,r in enumerate(self.labels) if r['source_offset'] in targets])
        g=sr.Globals();g.expressions=es;g.expression_count=len(es);g.labels=ls;g.label_count=len(ls)
        g.declarations=self.g.declarations;g.declaration_count=self.g.declaration_count
        return g,(es,ls,g)




def region_output(current,units_before,native,*,inputs=None,output_writer=None):
    """Canonicalize one complete native region output, including empty uses.

    Source-site IDs are primary expression records/reservations admitted once;
    they are not global emission ordinals. Full hydration translates those IDs
    only at the existing native resolver boundary. No names are scanned/replaced.
    """
    from . import definition_components as cc,definition_type_scopes as scopes,definition_checkpoint as dc
    from .source_definition_records import require_accepted_owner
    LOADED_SOURCE.require_current()
    require_accepted_owner(current)
    if inputs is not None and (inputs.current.store.root!=current.store.root or inputs.current.revision!=current.revision):
        raise ValueError('selected input owner/revision differs')
    if current.manifest['groups'][GROUP]['header']['schema']!=SCHEMA:
        raise scopes.WiderAnalysisRequired('stable region expressions require explicit source admission')
    expression_group=current.manifest['groups']['source_globals/expressions']
    expected={};count_delta=0
    for unit in units_before:
        descriptor=require_region_source_site(current,unit) if inputs is None else inputs.sites[f"field:{unit['section_index']:08x}:{unit['source_offset']:08x}"]
        expected[f"field:{unit['section_index']:08x}:{unit['source_offset']:08x}"]=descriptor
    def reserve(row):
        key=f"field:{row.get('source_section_index',0):08x}:{row.get('source_offset',0):08x}"
        descriptor=expression_group['chunks'].get(key) if inputs is None else inputs.sites.get(key)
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
        result={}
        for local,symbol in enumerate(program['symbols']):
            if inputs is None:
                descriptor=current.manifest['groups'][GROUP]['chunks'].get('n:'+symbol['name'])
                if descriptor is None:raise scopes.WiderAnalysisRequired('unadmitted region symbol definition')
                index=descriptor['symbol'];actual=read_symbol(current,index)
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
                        for row in current._chunk('source_globals/expressions',descriptor)]
    if sorted(map(dc.canonical,actual_expressions)) != sorted(map(dc.canonical,be)):
        raise ValueError('owned region expression baseline differs')
    # Complete-empty reservations are negative dependencies, not absent evidence.
    for unit in units_before:
        key=f"field:00000000:{unit['source_offset']:08x}"
        descriptor=expression_group['chunks'].get(key) if inputs is None else inputs.sites.get(key)
        if descriptor is not None:
            for row_id in descriptor.get('source_symbol_rows',{}).values():
                bu.setdefault((1,row_id),[]);au.setdefault((1,row_id),[])
    for key in bu.keys()|au.keys():
        actual=owned_uses(current,*key) if inputs is None else inputs.use_rows(*key)
        if actual!=bu.get(key,[]):raise ValueError('owned region reference baseline differs')
        count_delta+=len(au.get(key,[]))-len(actual)
    for unit,canonical in zip(units_before,before['instructions'],strict=True):
        saved=source_unit_at(current,unit['source_offset'])[3][1] if inputs is None else inputs.by_offset[unit['source_offset']]
        if saved['instruction_definition']!=canonical:raise ValueError('owned canonical region baseline differs')
    uses={};removed=[]
    for kind,row_id in bu.keys()|au.keys():
        key=f'u:{kind:08x}:{row_id:08x}';values=au.get((kind,row_id),[])
        old=(current.manifest['groups'][GROUP]['chunks'].get(key) if inputs is None else inputs.use_descriptors.get((kind,row_id)))
        if output_writer is not None:
            descriptor=output_writer.write(GROUP,key,values,descriptor=old,metadata={'count':len(values)})
            if descriptor is not None:uses[key]=descriptor
            elif old is not None:removed.append(key)
        elif values:uses[key]={**cc._put(current.store.root,values),'count':len(values)}
        elif old is not None:removed.append(key)
    return {'instructions':after['instructions'],'baseline_expressions':be,'candidate_expressions':ae,
            'uses':uses,'removed_uses':removed,'use_delta':count_delta,'expression_dependencies':expected,
            'native_capture_work':[p['work'] for p in programs]}
