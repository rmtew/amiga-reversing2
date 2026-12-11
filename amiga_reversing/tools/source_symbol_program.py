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
    for row in result['source_globals']['labels']:row.pop('identifier_definition',None)
    result['source_globals']['symbol_program']={'schema':SCHEMA,'owner':'self','namespace':'source-global',
        'symbols':encoded['symbols'],'uses':encoded['uses'],
        'policy_sha256':dc.sha(dc.canonical({k:v for k,v in document['policy'].items() if k!='entry_comments'}))}
    iterator=iter(encoded['instructions'])
    for row in result['source_selections']:
        row.pop('identifier_contribution',None)
        if row['kind']=='instruction':row['instruction_definition']=next(iterator)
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
