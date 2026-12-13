"""Native contributions inside accepted source records; no reverse index.

The enclosing authenticated canonical owner supplies `self`. Partial coverage
never authorizes a bounded rename. Changed records use the same native classifier
as capture, before the existing atomic publisher; untouched records stay shared.
"""
import ctypes as C
import json
from amiga_reversing.disasm.behaviour_validation import LoadedSource

LOADED_SOURCE=LoadedSource(__file__)

SCHEMA='native-source-identifiers-v1'
CONTRACT={'schema':SCHEMA,'coverage':'partial','scope':'base-source-records','unqualified':['expressions','declarations','runtime_aliases','packaging']}
UNKNOWN={'schema':SCHEMA,'state':'unknown','uses':[],'reason':'unqualified-source-record'}


def _call(dll,function,args):
    out=C.c_void_p()
    try:
        if function(*args,C.byref(out)) or not out.value:
            raise ValueError('native identifier contribution refused')
        return json.loads(C.string_at(out).decode('utf-8'))
    finally:
        if out.value:dll.platform_file_free_text(out)


def _dll(header):
    from amiga_reversing.tools import definition_checkpoint as dc
    dll=dc.cb._platform_file_dll(dc.ROOT)
    if dc.cb.native_backend_identity(dc.ROOT)['sha256']!=header['backend_sha256']:
        raise ValueError('identifier contribution backend differs')
    return dll


def instruction(dll,raw,unit,*,profile=None):
    from amiga_reversing.tools import source_definition_records as sr
    if unit['kind']!='instruction' or not unit.get('instruction_definition'):
        return dict(UNKNOWN)
    record=sr.instruction(unit['instruction_definition'])
    f=dll.m68k_render_source_instruction_identifiers_json_alloc
    f.argtypes=[C.c_void_p,C.c_uint32,C.POINTER(sr.Instruction),C.POINTER(C.c_void_p),C.POINTER(C.c_size_t)]
    f.restype=C.c_int
    out=C.c_void_p();metrics=(C.c_size_t*5)()
    try:
        if f(raw,len(raw),C.byref(record),C.byref(out),metrics if profile is not None else None) or not out.value:
            raise ValueError('native identifier instruction refused')
        result=json.loads(C.string_at(out).decode('utf-8'))
        if profile is not None:profile.update(zip(('json_arena_owned_bytes','output_allocation_bytes','planned_record_size','display_operands_visited','arena_blocks'),metrics))
        return result
    finally:
        if out.value:dll.platform_file_free_text(out)


def label(dll,row):
    from amiga_reversing.tools import source_definition_records as sr
    record=sr._record(sr.Label,row)
    f=dll.m68k_render_source_label_identifier_json_alloc
    f.argtypes=[C.POINTER(sr.Label),C.POINTER(C.c_void_p)];f.restype=C.c_int
    return _call(dll,f,(C.byref(record),))


def _unit(dll,raw,row):
    expected=instruction(dll,raw,row)
    if row.get('identifier_contribution')!=expected:
        raise ValueError('missing or stale native identifier contribution')


def _label(dll,row):
    if row.get('identifier_definition')!=label(dll,row):
        raise ValueError('missing or stale native namespace definition')


def validate_document(document,raw):
    LOADED_SOURCE.require_current()
    from .source_symbol_program import validate as validate_symbols
    validate_symbols(document,raw)
    contract=document.get('source_globals',{}).get('identifier_contract')
    if contract is None:return  # Legacy is unqualified, never complete-empty.
    if contract!=CONTRACT:raise ValueError('incompatible identifier coverage contract')
    dll=_dll(document)
    for row in document['source_globals']['labels']:_label(dll,row)
    for row in document['source_selections']:_unit(dll,raw,row)


def _producer_chunks(base,name,group):
    if group is None:return {}
    if group['kind']=='value':
        # Empty lists use the ordinary scalar encoding. Authenticate the value;
        # an absent or malformed producer family is not complete-empty coverage.
        value=base._chunk(name,group['object'])
        if not isinstance(value,list) or value:
            raise ValueError('scalar identifier producer family must be an empty list')
        return {}
    if group['kind'] not in {'ordered-list','paged-list'}:
        raise ValueError('unsupported identifier producer family encoding')
    return group['chunks']


def validate_changes(base,changes,removed,*,restore_prior=None):
    LOADED_SOURCE.require_current()
    from . import definition_owned_program as primary
    relevant={'source_selections','source_globals/labels','source_globals/identifier_contract',primary.GROUP}
    if not (relevant & (changes.keys()|set(removed))):return
    name='source_globals/identifier_contract'
    prior=base.manifest['groups'].get(name)
    if prior is not None and name in removed and 'source_globals/symbol_program' in changes:
        from .source_symbol_program import validate_changes as validate_symbols
        # Replace partial identifier annotations with the complete canonical
        # program in this same transaction. A marker alone grants nothing:
        # validate all program/source records through the existing native path.
        validate_symbols(base,changes,removed,restore_prior=restore_prior)
        return
    if prior is not None and (name in removed or changes.get(name,prior) is None):
        # An exact inverse may return to an authenticated older, unqualified
        # revision. Ordinary proposals cannot silently discard the contract.
        if (restore_prior is None or restore_prior.store.root!=base.store.root or
                restore_prior.manifest['header']!=base.manifest['header']):
            raise ValueError('identifier contract cannot be dropped')
        for family in relevant:
            proposed=None if family in removed else changes.get(family,base.manifest['groups'].get(family))
            if proposed!=restore_prior.manifest['groups'].get(family):
                raise ValueError('identifier inverse differs from prior source records')
        return  # Complete restoration of legacy/unknown coverage, not empty.
    contract=changes.get(name,prior)
    if contract is None:
        if prior is not None:raise ValueError('identifier contract cannot be dropped')
        return  # Old producer records keep explicit legacy/unqualified status.
    if 'source_globals/labels' in removed or 'source_selections' in removed and primary.GROUP not in changes:
        raise ValueError('identifier producer family cannot be omitted')
    if base._chunk(name,contract['object'])!=CONTRACT:raise ValueError('incompatible identifier coverage contract')
    dll=_dll(base.manifest['header'])
    if primary.GROUP in changes:
        group=changes[primary.GROUP];primary.require_header(group,primary.GROUP)
        previous=base.manifest['groups'].get(primary.GROUP)
        keys=group['chunks'].changed_keys(previous['chunks']) if previous is not None else group['chunks']
        units=[]
        for key in keys:
            d=group['chunks'].get(key)
            if d is None:continue
            value=primary.read(base,d);unit=primary.unit(value)
            _unit(dll,base.raw,unit)
            if previous is None:units.append(unit)
        if previous is None:
            from .source_definition_records import OwnedOutputReplacement
            OwnedOutputReplacement._coverage(units,len(base.raw))
    for name in ('source_selections','source_globals/labels'):
        if name=='source_selections' and (name in removed or primary.GROUP in changes):continue
        group=changes.get(name)
        if group is None:
            if prior is not None:continue
            group=base.manifest['groups'].get(name)
        if group is None:continue
        old=base.manifest['groups'].get(name) if prior is not None else None
        chunks=_producer_chunks(base,name,group);previous=_producer_chunks(base,name,old)
        keys=chunks.changed_keys(previous) if hasattr(chunks,'changed_keys') else chunks.keys()
        for key in keys:
            descriptor=chunks.get(key)
            if descriptor is None or (old and descriptor==previous.get(key)):continue
            for _,row in base._chunk(name,descriptor):
                if name=='source_selections':_unit(dll,base.raw,row)
                else:_label(dll,row)


def adopt_instruction(row,native):
    """Replace the native producer record and its contribution together.

    Callers retain their admitted coordinates/annotations. Native windows may
    have been rebased before this seam; referenced source identities are not
    rewritten by a Python scanner.
    """
    if native.get('kind')!='instruction' or 'instruction_definition' not in native:
        raise ValueError('native instruction producer missing')
    if 'identifier_contribution' not in native:
        raise ValueError('native instruction contribution missing')
    row['instruction_definition']=native['instruction_definition']
    row['identifier_contribution']=native['identifier_contribution']
    return row
