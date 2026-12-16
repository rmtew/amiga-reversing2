"""Exact-root native allocation inputs, borrowed for one read operation.

The existing native report owns reference discovery. It is bound only when a
complete native generation is published; selected edits never refresh it.
"""
import ctypes as C
import hashlib
import json
import tempfile
from pathlib import Path
from . import definition_resources as resources,definition_checkpoint as dc
from . import definition_append_current as primary,definition_owned_program as owned

SOURCE=Path(__file__);SHA=hashlib.sha256(SOURCE.read_bytes()).hexdigest()
SCHEMA='accepted-allocation-inputs-v1'
PROJECTED_GROUPS=('source_record_views','source_routine_inputs','source_expression_ownership')


def roots(current):
    """Ordered family inputs and absence, without opening unrelated bodies."""
    resources.read(SOURCE,sha256=SHA,category='tool-source')
    policy=current.value('append_policy_fields')
    paths=[current.owner+primary.SEP+'header',primary.rk(current.owner,owned.GROUP,''),
        primary.rk(current.owner,'source_globals/',''),primary.rk(current.owner,'definitions/','')]
    # Family-name prefixes include the r separator only after the family name.
    paths[2]=current.owner+primary.SEP+'r'+primary.SEP+'source_globals/'
    paths[3]=current.owner+primary.SEP+'r'+primary.SEP+'definitions/'
    for family in policy:
        if family=='entry_comments':continue
        name='policy/'+family
        paths.extend((primary.rk(current.owner,name,''),primary.sk(current.owner,name),primary.ok(current.owner,name)))
    result={}
    for path in paths:
        ref=current.store.subtree(current.tree,path)
        result[path[len(current.owner)+1:]]=None if ref is None else ref.meaning.hex()
    return {'schema':SCHEMA,'policy_fields':list(policy),'roots':result}


def bind_report(current):
    """Called only for freshly produced complete admission/generation output."""
    report=current.value('source_dependencies')
    if 'memory_regions' not in report:return {}
    # Native discovery precedes contextual projection. Such a report cannot
    # certify the projected generation; retain unknown coverage, never refresh.
    if any(name in current.manifest['groups'] for name in PROJECTED_GROUPS):return {}
    if not report.get('memory_region_source_sha256'):raise ValueError('native allocation report lacks source provenance')
    binding={**roots(current),'report_sha256':dc.sha(dc.canonical(report['memory_regions']))}
    after={**report,'allocation_input_binding':binding}
    return primary.selected_replacement(current,'source_dependencies',report,after)


def plan(current,region_id,layout_id,actual_base,*,work=None):
    resources.read(SOURCE,sha256=SHA,category='tool-source')
    dc.cb.validate_allocation_plan_request(region_id,layout_id,actual_base)
    from . import source_definition_records as sr
    report=current.value('source_dependencies')
    fields=current.value('append_policy_fields')
    required={'memory_regions','memory_layouts','bootstrap_contracts','execution_views','target_equates','manual_runtime_address_refs','selected_memory_layout_id'}
    policy={name:current.value('policy/'+name) for name in fields if name in required}
    if policy.get('selected_memory_layout_id'):raise ValueError('allocation input closure requires unprojected accepted source')
    geometry=policy.get('memory_regions',[])
    region=next((r for r in geometry if r['region_id']==region_id),None)
    layouts=policy.get('memory_layouts',[])
    layout=next((r for r in layouts if r['layout_id']==layout_id),None)
    offsets=set();ranges=[]
    if region is not None and layout is not None:
        if any(name in current.manifest['groups'] for name in PROJECTED_GROUPS):
            raise ValueError('analysis_not_ready: allocation projected-context coverage is unknown')
        wanted=roots(current);bound=report.get('allocation_input_binding')
        if bound!={**wanted,'report_sha256':dc.sha(dc.canonical(report.get('memory_regions')))}:
            raise ValueError('analysis_not_ready: allocation reference coverage is stale or unavailable')
        if region.get('source_domain')!='runtime_only' or any(r.get('address_frame') for r in geometry):
            raise ValueError('allocation input closure requires wider source-image/address-frame ownership')
        native=report['memory_regions']
        for row in native['items']:
            if row['region_id']!=region_id:continue
            for ref in row['references']:
                if ref['section_index']!=0:raise ValueError('external allocation reference owner')
                offsets.add(ref['source_offset'])
            for ref in row['typed_data_pointer_sites']:
                if ref['source_section_index']!=0:raise ValueError('external allocation pointer owner')
                offsets.add(ref['source_offset'])
        if native.get('allocation_reference_scope')!='runtime-only-allocation-inputs-v1' or not isinstance(native.get('allocation_pointer_candidates'),list) or not isinstance(native.get('allocation_instruction_candidates'),list):
            raise ValueError('analysis_not_ready: allocation pointer coverage is unknown')
        def overlaps(address,width=1):
            return address<region['runtime_address']+region['size'] and region['runtime_address']<address+width
        for ref in native['allocation_instruction_candidates']:
            if not overlaps(ref['address'],ref['width']):continue
            if ref['source_section_index']!=0:raise ValueError('external allocation instruction owner')
            offsets.add(ref['source_offset'])
        for ref in native['allocation_pointer_candidates']:
            if not overlaps(ref['logical_address']):continue
            if ref['source_section_index']!=0:raise ValueError('external allocation expression owner')
            offsets.add(ref['source_offset'])
        for boot in policy.get('bootstrap_contracts',[]):
            offsets.update((boot['comparison_source_offset'],boot['continuation_source_offset']))
            ranges.append((boot['helper_source_start'],boot['helper_source_end']))
    cells={}
    def take(offset):
        key,_,cell=owned.at(current,offset)
        if cell[1]!=offset:raise ValueError('allocation source anchor differs')
        cells[key]=cell
    for offset in sorted(offsets):take(offset)
    for start,end in ranges:
        for key,_,cell in owned.SourceRead.open(current).range(start,end):cells[key]=cell
    expressions=sorted((e for cell in cells.values() for e in cell[5]),key=owned.expression_order)
    globals_,keep=sr.borrow_source_globals({'expressions':expressions,'declarations':[],'labels':[]})
    units=[owned.unit(c) for c in cells.values() if c[3]==1]
    ins=(sr.Instruction*len(units))(*(sr.instruction(u['instruction_definition']) for u in sorted(units,key=lambda u:u['source_offset'])))
    program=sr.Program();program.globals=globals_;program.instructions=ins;program.instruction_count=len(ins)
    dll=dc.cb._platform_file_dll(dc.ROOT)
    function=dll.platform_file_accepted_runtime_allocation_v1
    function.argtypes=[C.c_char_p,C.c_char_p,C.c_uint32,C.c_uint32,C.c_uint32,C.c_char_p,
        C.POINTER(sr.Program),C.c_char_p,C.c_char_p,C.c_int,C.c_uint32,C.POINTER(C.c_void_p),C.POINTER(C.c_void_p)]
    function.restype=C.c_int
    out,error=C.c_void_p(),C.c_void_p();context=current.manifest['header']['context']
    with tempfile.TemporaryDirectory(prefix='accepted-allocation-') as folder:
        policy_bytes=dc.native_policy_bytes(policy,current.owner)
        metadata=Path(folder)/'policy.json';metadata.write_bytes(policy_bytes)
        from .definition_type_scopes import native_allocation_snapshot
        before=native_allocation_snapshot(dll)
        status=function(context['platform'].encode(),str(current.original).encode(),context['entry_address'] or 0,1,context['load_address'],
            str(metadata).encode(),C.byref(program),region_id.encode(),layout_id.encode(),int(actual_base is not None),actual_base or 0,C.byref(out),C.byref(error))
        # Operation-owned native input is checked before its lifetime ends.
        # It cannot be registered as a durable frame resource after deletion.
        try:policy_unchanged=metadata.read_bytes()==policy_bytes
        except OSError:policy_unchanged=False
    after=native_allocation_snapshot(dll)
    if work is not None:
        work.update(scope='accepted_reference_closure',source_cells=len(cells),instruction_records=len(ins),expression_records=len(expressions),
            policy_families=sorted(policy),policy_bytes=len(policy_bytes),policy_verification_bytes=len(policy_bytes),original_bytes=len(current.raw),
            ffi_array_bytes=sum(C.sizeof(x) for x in keep)+C.sizeof(ins)+C.sizeof(program),
            native_allocator={'enabled':bool(before.enabled and after.enabled),'calls':after.calls-before.calls,'requested_bytes':after.requested_bytes-before.requested_bytes},
            declared_regions=len(geometry),runtime_equates=len(policy.get('target_equates',[])),reference_inventory_rows=sum(len(row['references'])+len(row['typed_data_pointer_sites']) for row in report.get('memory_regions',{}).get('items',[])))
    try:
        if not policy_unchanged:raise ValueError('accepted allocation policy input changed during native planning')
        message=C.string_at(error).decode() if error.value else ''
        if status or not out.value:raise ValueError('accepted allocation input refused: '+message)
        return json.loads(C.string_at(out).decode())
    finally:
        if out.value:dll.platform_file_free_text(out)
        if error.value:dll.platform_file_free_text(error)
