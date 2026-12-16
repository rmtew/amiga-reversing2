"""One producer-owned native output lifetime before portable serialization.

This contract is a prerequisite, not credit for the normal source-family gate.
It tests actual owned typed arrays, not a Python scanner of rendered source.
"""
import ctypes as C
import json
import hashlib

import pytest
from amiga_reversing.tools import definition_checkpoint as dc
from amiga_reversing.tools import source_definition_records as sr
from tests.test_definition_call_inputs import call_routine


class Symbol(C.Structure):
    _fields_=[('origin',C.c_uint32),('section',C.c_uint32),('offset',C.c_uint32),
              ('declaration_kind',C.c_uint32),('declaration_ordinal',C.c_uint32),('name',C.c_char*256)]


class Use(C.Structure):
    _fields_=[(n,C.c_uint32) for n in ('kind','row','field','operand','symbol')]


class Generation(C.Structure):
    _fields_=[('globals',sr.Globals),('instructions',C.POINTER(sr.Instruction)),('instruction_count',C.c_size_t),
              ('symbols',C.POINTER(Symbol)),('symbol_count',C.c_size_t),('uses',C.POINTER(Use)),
              ('use_count',C.c_size_t),('owned_array_bytes',C.c_size_t),('owned_domains',C.c_uint32),('state',C.c_uint32)]


def api(dll):
    create=dll.m68k_render_source_generation_create_v2
    create.argtypes=[C.POINTER(sr.Globals),C.POINTER(sr.Instruction),C.c_size_t,C.c_uint32,C.POINTER(Generation)]
    create.restype=C.c_int
    dll.m68k_render_source_generation_destroy_v2.argtypes=[C.POINTER(Generation)]
    dll.m68k_render_source_generation_destroy_v2.restype=None
    dll.m68k_render_source_generation_json_alloc_v2.argtypes=[C.POINTER(Generation),C.POINTER(C.c_void_p)]
    dll.m68k_render_source_generation_json_alloc_v2.restype=C.c_int
    dll.m68k_render_source_generation_state_v2.argtypes=[C.POINTER(Generation),C.c_uint32]
    dll.m68k_render_source_generation_state_v2.restype=C.c_uint32
    return create


def encoded(dll,g):
    out=C.c_void_p()
    try:
        assert dll.m68k_render_source_generation_json_alloc_v2(C.byref(g),C.byref(out))==0
        return C.string_at(out.value)
    finally:
        if out.value:dll.platform_file_free_text(out)


def test_actual_output_is_owned_before_serialization(call_routine,record_property):
    dll=dc.cb._platform_file_dll(dc.ROOT);create=api(dll)
    doc=call_routine.document();program,keep=sr.prepare_program(dll,doc)
    generation=Generation()
    assert create(C.byref(program.globals),program.instructions,program.instruction_count,15,C.byref(generation))==0
    try:
        before=encoded(dll,generation)
        assert create(C.byref(program.globals),program.instructions,program.instruction_count,15,C.byref(generation))!=0
        assert encoded(dll,generation)==before
        assert generation.state==2 and generation.owned_domains==31
        # The descriptor adds no heap allocation. Existing six canonical arrays
        # are independently owned; input poisoning cannot affect the output.
        assert C.addressof(generation.instructions.contents)!=C.addressof(program.instructions.contents)
        C.memset(program.instructions,0,program.instruction_count*C.sizeof(sr.Instruction))
        assert encoded(dll,generation)==before
        # Exact public fixture transport captured with dffd4899 engine
        # 346382d53f785414add44b924c9db5d9e15769ca3f1958d26ee0b30b28670be4.
        # The new output lifetime must not reorder/reinterpret source records.
        result=json.loads(before)
        # Explicit body-v1 transport extends, rather than reinterprets, the
        # previous wire. Its canonical-field projection must remain exact.
        legacy={k:v for k,v in result.items() if k not in ('body_scope','body_units')}
        legacy['work']={k:v for k,v in legacy['work'].items() if not k.startswith('body_')}
        assert hashlib.sha256(json.dumps(legacy,separators=(',',':')).encode()).hexdigest()=='be713b812cb32a2cc3c729b8e1b8e7215d3acf83e1670ea80b8847e0aa23f845'

        assert result['work']['arrays']==6
        assert result['work']['owned_array_requested_bytes']==generation.owned_array_bytes
        assert [(r['source_section_index'],r['source_offset'],r['source_size']) for r in result['instructions']]==[
            (u['section_index'],u['source_offset'],u['source_size']) for u in doc['source_selections'] if u['kind']=='instruction']
        record_property('owned_generation',{'arrays':6,'owned_array_bytes':generation.owned_array_bytes,
            'instructions':generation.instruction_count,'symbols':generation.symbol_count,'uses':generation.use_count,
            'transport_bytes':len(before),'input_poison_retained_output_exact':True})
    finally:dll.m68k_render_source_generation_destroy_v2(C.byref(generation))
    assert generation.state==0 and not generation.instructions and not generation.symbols and not generation.uses
    dll.m68k_render_source_generation_destroy_v2(C.byref(generation)) # idempotent close


def test_complete_empty_is_not_unknown_or_import_ownership():
    dll=dc.cb._platform_file_dll(dc.ROOT);create=api(dll)
    empty=sr.Globals();generation=Generation()
    assert dll.m68k_render_source_generation_state_v2(C.byref(generation),1)==0
    # A regional producer owns source/expressions, not imported declarations
    # and labels, even when its transport carries those imports for resolution.
    assert create(C.byref(empty),None,0,9,C.byref(generation))==0
    try:
        assert generation.state==1
        assert dll.m68k_render_source_generation_state_v2(C.byref(generation),1)==1
        assert dll.m68k_render_source_generation_state_v2(C.byref(generation),8)==1
        assert dll.m68k_render_source_generation_state_v2(C.byref(generation),2)==0
        assert dll.m68k_render_source_generation_state_v2(C.byref(generation),4)==0
        assert dll.m68k_render_source_generation_state_v2(C.byref(generation),3)==0
        # Canonical instruction/expression capture has no byte/data-body
        # producer. It cannot authorize a complete region/body replacement.
        assert dll.m68k_render_source_generation_state_v2(C.byref(generation),16)==0
    finally:dll.m68k_render_source_generation_destroy_v2(C.byref(generation))
    assert create(C.byref(empty),None,0,0,C.byref(generation))!=0
    assert create(C.byref(empty),None,0,16,C.byref(generation))!=0


class Producer(C.Structure):
    _fields_=[(n,C.c_uint32) for n in ('section','offset','size','kind','operand')]


def test_full_and_selected_emit_stable_source_producer_ids(call_routine):
    dll=dc.cb._platform_file_dll(dc.ROOT);create=api(dll)
    producer=dll.m68k_render_source_generation_producer_v2
    producer.argtypes=[C.POINTER(Generation),C.c_uint32,C.c_size_t,C.POINTER(Producer)];producer.restype=C.c_int
    doc=call_routine.document();program,keep=sr.prepare_program(dll,doc)
    full,selected=Generation(),Generation()
    assert create(C.byref(program.globals),program.instructions,program.instruction_count,15,C.byref(full))==0
    # Select a non-tail row, retaining its original physical source coordinate.
    row=next(n for n in range(program.instruction_count) if program.instructions[n].source_offset==10)
    instruction=(sr.Instruction*1)(program.instructions[row])
    imports=sr.Globals();imports.labels=program.globals.labels;imports.label_count=program.globals.label_count
    imports.declarations=program.globals.declarations;imports.declaration_count=program.globals.declaration_count
    try:
        assert create(C.byref(imports),instruction,1,9,C.byref(selected))==0
        try:
            a,b=Producer(),Producer()
            assert producer(C.byref(full),8,row,C.byref(a))==0
            assert producer(C.byref(selected),8,0,C.byref(b))==0
            assert bytes(a)==bytes(b)
            assert b.offset==10 and b.kind==4
            assert producer(C.byref(selected),8,1,C.byref(b))!=0
            assert producer(C.byref(selected),2,0,C.byref(b))!=0 # import is not an output
            assert dll.m68k_render_source_generation_state_v2(C.byref(selected),1)==1
            # Held previous generation remains independent of selected release.
            frozen=encoded(dll,full)
        finally:dll.m68k_render_source_generation_destroy_v2(C.byref(selected))
        assert encoded(dll,full)==frozen
    finally:dll.m68k_render_source_generation_destroy_v2(C.byref(full))


def test_selected_generation_rejects_foreign_source_and_overlapping_bodies(call_routine):
    dll=dc.cb._platform_file_dll(dc.ROOT);create=api(dll)
    doc=call_routine.document();program,keep=sr.prepare_program(dll,doc)
    generation=Generation();empty=sr.Globals()
    duplicate=(sr.Instruction*2)(program.instructions[0],program.instructions[0])
    assert create(C.byref(empty),duplicate,2,9,C.byref(generation))!=0
    assert generation.state==0
    if program.globals.expression_count:
        # Real native emitted expression, deliberately remove all its source
        # sites from the selected producer while retaining its imports.
        assert create(C.byref(program.globals),None,0,9,C.byref(generation))!=0
        assert generation.state==0
    else:pytest.fail('fixture must actually exercise owned expressions')


def test_saved_parent_requires_real_engine_readmission(call_routine):
    from pathlib import Path
    from amiga_reversing.tools.definition_revisions import RevisionStore
    old=json.loads((Path(__file__).parent/'fixtures/restore/dffd4899-call-checkpoint.json').read_text())
    original=call_routine.original
    assert old['backend_sha256']=='346382d53f785414add44b924c9db5d9e15769ca3f1958d26ee0b30b28670be4'
    assert old==dc.seal(old)
    before=dc.canonical(old);store=RevisionStore(original.parent/'old-engine-refusal')
    with pytest.raises(ValueError,match='incompatible native backend'):
        store.import_current(old,original,expected_parent=None)
    assert dc.canonical(old)==before and not (store.root/'HEAD').exists()
    # The fixture is independently admitted by the actual current engine.
    # No old proof or engine digest is relabelled to make import succeed.
    fresh=call_routine.document()
    assert fresh['backend_sha256']!=old['backend_sha256']
    for field in ('policy','definitions','source_globals','source_selections','source_presentation'):
        assert fresh[field]==old[field],field
    reopened=call_routine.store.open_current(original,revision=call_routine.revision)
    assert reopened.document()==fresh


@pytest.mark.parametrize('disk',[False,True])
def test_normal_wide_output_generation_owns_every_body_before_publish(tmp_path,disk,record_property):
    """The next adoption gate, intentionally red until body output joins capture.

    Successful old-family rendering is a control, not ownership permission.
    Domain 16 is the required typed body member domain in this contract. Merely
    setting a completeness bit cannot pass: every actual body's native identity
    must be returned, including its class and exact original coordinates.
    """
    from tests.test_restore_owner_label_control import admitted_owner
    from tests.test_restore_caller_session import MemberSession,normal_current
    from tests.restore_workflow.fixture import fresh_server
    from tests.restore_workflow.cases import undo,source
    from tests.test_restore_region_disk import selected
    from unittest.mock import patch
    native=dc.reconcile_artifact;captured=[]
    def observed(*args,**kwargs):
        artifact,outputs,elapsed=native(*args,**kwargs)
        captured.append(outputs)
        return artifact,outputs,elapsed
    with admitted_owner(tmp_path,disk) as (client,f,initial,start,admission):
        base=client.ready()['revision'];before=source(client);row=client.call('inspect',source_offset=24)
        with patch.object(dc,'reconcile_artifact',observed):
            changed=client.complete(client.call('interpret',expected_revision=row['revision'],command_id='target.code.seed',
                context=row.get('target_context',{'kind':'target'}),parameters={'hunk':0,'addr':40,'name':'owned_body_entry'},
                evidence={'reason':'Require the wide producer to own the complete changed source bodies.',
                          'evidence_refs':[row['locator']['row_key']]}))
        assert captured and captured[-1].get('canonical_program'), 'must reach the actual full canonical producer'
        owner=selected(f)[1] if disk else normal_current(f);doc=owner.document()
        from amiga_reversing.tools import definition_owned_program as owned_program
        assert owned_program.present(owner) and not owned_program.LEGACY & set(owner.manifest['groups'])
        assert 'rows' not in owner._borrow_value('source_dependencies'), 'cold observations must have only their separately addressed authority'
        kinds={'instruction':1,'platform_opcode':2,'relocation_anchor':3,'relocation':4,
               'structured_data':5,'string':6,'bytes':7,'reserve':8}
        expected=[(u['section_index'],u['source_offset'],u['source_size'],kinds[u['kind']])
                  for u in doc['source_selections'] if u['kind']!='instruction']
        assert expected,'fixture must contain actual non-instruction source bodies'
        dll=dc.cb._platform_file_dll(dc.ROOT);create=api(dll);program,keep=sr.prepare_program(dll,doc)
        producer=dll.m68k_render_source_generation_producer_v2
        producer.argtypes=[C.POINTER(Generation),C.c_uint32,C.c_size_t,C.POINTER(Producer)];producer.restype=C.c_int
        generation=Generation();actual=[]
        assert create(C.byref(program.globals),program.instructions,program.instruction_count,15,C.byref(generation))==0
        try:
            for n in range(len(expected)):
                cell=Producer()
                if producer(C.byref(generation),16,n,C.byref(cell))==0:
                    actual.append((cell.section,cell.offset,cell.size,cell.kind))
        finally:dll.m68k_render_source_generation_destroy_v2(C.byref(generation))
        # Refuse stale adoption only after ordinary durability, current reads,
        # restart and exact inverse have been exercised without a new codec.
        after=source(client)
        with fresh_server() as (origin,_):
            fresh=MemberSession(origin,f);assert source(fresh)==after
            undo(fresh,changed['action']);assert fresh.ready()['revision']==base and source(fresh)==before
        record_property('body_generation_gate',{'disk':disk,'normal_wide_save_reopen_inverse':True,
            'full_producer_calls':len(captured),'expected_body_cells':expected,'owned_body_cells':actual})
        assert actual==expected,'full output still loses body ownership before cell publication; do not adopt generation as complete'
