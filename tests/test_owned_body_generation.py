"""Exact typed bodies from the shared native producer, not listing text."""
import copy
import ctypes as C
import json
from unittest.mock import patch

import pytest
from amiga_reversing.tools import definition_checkpoint as dc, source_definition_records as sr
from amiga_reversing.tools.definition_type_scopes import native_allocation_snapshot
from amiga_reversing.tools.definition_resources import freeze
from tests.test_owned_native_generation import Generation,api,encoded
from tests.test_definition_call_inputs import call_routine
from tests.test_restore_owner_label_control import admitted_owner
from tests.test_restore_caller_session import MemberSession
from tests.restore_workflow.fixture import fresh_server
from tests.restore_workflow.cases import source,OperationRefusal


@pytest.mark.parametrize('disk',[False,True])
def test_actual_body_payload_is_owned_without_callback_lifetimes(tmp_path,disk,record_property):
    with admitted_owner(tmp_path,disk) as (client,f,current,_,admission):
        document=current.document();dll=dc.cb._platform_file_dll(dc.ROOT);create=api(dll)
        program,keep=sr.prepare_program(dll,document);generation=Generation()
        before=native_allocation_snapshot(dll)
        assert create(C.byref(program.globals),program.instructions,program.instruction_count,15,C.byref(generation))==0
        after=native_allocation_snapshot(dll)
        try:
            wire=encoded(dll,generation);value=json.loads(wire);b=generation.globals.source_bodies
            assert sr.source_body_semantics(value['body_units'])==sr.source_body_semantics(document['source_selections'])
            assert value['body_scope']=={'schema':'accepted-source-bodies-v1','complete':True,'section':0,'start':0,'end':document['input']['size']}
            assert b.count==b.capacity==3 and b.owner_count==b.owner_capacity==3
            assert b.relocation_count==b.relocation_capacity==0
            assert C.sizeof(sr.SourceBodyCell)==24
            assert C.addressof(b.cells.contents)!=C.addressof(program.globals.source_bodies.cells.contents)
            assert C.addressof(b.owners.contents)!=C.addressof(program.globals.source_bodies.owners.contents)
            assert after.enabled and after.calls-before.calls==8 # six canonical + two right-sized body arrays
            assert after.requested_bytes-before.requested_bytes==generation.owned_array_bytes
            body_bytes=b.capacity*C.sizeof(sr.SourceBodyCell)+b.owner_capacity*C.sizeof(sr.Owner)
            assert value['work']['body_array_owned_bytes']==body_bytes
            proof={'scope':value['body_scope'],'units':freeze(value['body_units']),
                   'binding':sr.body_output_binding(document)}
            sr.require_owned_body_output(document,{'owned_body_output':proof})
            for field,invalid in [('member','same-address-overlay'),('backend_sha256','0'*64),('policy_sha256','0'*64)]:
                wrong={**proof,'binding':{**proof['binding'],field:invalid}}
                with pytest.raises(ValueError,match='ownership is missing'):
                    sr.require_owned_body_output(document,{'owned_body_output':wrong})
            # Authored entry annotations do not alter body-selection inputs.
            noted={**document,'policy':{**document['policy'],'entry_comments':[{'hunk':0,'addr':24,'comment':'Independent note.'}]}}
            sr.require_owned_body_output(noted,{'owned_body_output':proof})
            # Poison actual FFI inputs after capture. Both ranges and semantic
            # payloads belong to the generation, independent of its producer.
            program.globals.source_bodies.cells[0].source_offset+=1
            program.globals.source_bodies.owners[0].has_constant_value=1
            program.globals.source_bodies.owners[0].constant_value=123
            assert encoded(dll,generation)==wire
            record_property('body_lifetime',{'disk':disk,'admission_seconds':admission,
                'generation_allocation_calls':after.calls-before.calls,'generation_requested_bytes':after.requested_bytes-before.requested_bytes,
                'body_owned_bytes':body_bytes,'span_bytes':C.sizeof(sr.SourceBodyCell),'body_cells':b.count,
                'owner_rows':b.owner_count,'body_wire_bytes':len(json.dumps(value['body_units'],separators=(',',':'))),
                'source_input_poison_output_exact':True,'peak':'not measured; owned/requested bytes are not peak'})
        finally:dll.m68k_render_source_generation_destroy_v2(C.byref(generation))
        assert not generation.globals.source_bodies.cells and not generation.globals.source_bodies.owners


@pytest.mark.parametrize('disk',[False,True])
def test_same_coverage_changed_payload_cannot_publish_as_native_output(tmp_path,disk,record_property):
    native=dc.reconcile_artifact;changes=[]
    with admitted_owner(tmp_path,disk) as (client,f,current,_,_):
        base=client.ready()['revision'];original=source(client);row=client.call('inspect',source_offset=24)
        def altered(*args,**kwargs):
            artifact,captured,elapsed=native(*args,**kwargs)
            unit=next(v for v in captured['source_selections'] if v['kind']=='structured_data')
            coordinates=(unit['section_index'],unit['source_offset'],unit['source_size'],unit['kind'])
            with pytest.raises(TypeError):unit['selected_owner']['constant_value']=123
            forged=copy.deepcopy(unit)
            forged['selected_owner']['has_constant_value']=1
            forged['selected_owner']['constant_value']=123
            captured['source_selections']=[forged if v is unit else v for v in captured['source_selections']]
            # Replace both proposed aliases; their original immutable owned
            # generation must still refuse the altered payload.
            captured['canonical_program']['body_units']=[forged if v is unit else v for v in captured['canonical_program']['body_units']]
            changes.append(coordinates)
            return artifact,captured,elapsed
        with patch.object(dc,'reconcile_artifact',altered),pytest.raises(OperationRefusal,match='owned native body payload differs'):
            client.complete(client.call('interpret',expected_revision=row['revision'],command_id='target.code.seed',
                context=row.get('target_context',{'kind':'target'}),parameters={'hunk':0,'addr':40,'name':'tampered_body_entry'},
                evidence={'reason':'Same coordinates cannot certify altered native body semantics.',
                          'evidence_refs':[row['locator']['row_key']]}))
        assert len(changes)==1 and client.ready()['revision']==base and source(client)==original
        with fresh_server() as (origin,_):
            reopened=MemberSession(origin,f);assert reopened.ready()['revision']==base and source(reopened)==original
        record_property('body_payload_refusal',{'disk':disk,'same_coordinates':changes,'native_calls':1,'head_unchanged':True,'fresh_reopen_exact':True})


def body_inputs():
    """Public explicit raw/relocation/opaque-tail definitions; no byte decoding."""
    bodies=(sr.SourceBodyCell*3)(sr.SourceBodyCell(0,0,4,0,0,7),sr.SourceBodyCell(0,4,4,0,1,4),sr.SourceBodyCell(0,8,8,0,0,7))
    # IR relocation-ref kind4 is defined by m68k_fact_ir.h, not an ISA guess.
    relocations=(dc.Fact*1)(dc.Fact(kind=4,confidence=3,section_index=0,offset=4,size=4,
        target_section_index=0,target_offset=12,target_addend=-4,has_runtime_address=1,runtime_address=0x100C))
    labels=(sr.Label*1)(sr.Label(source_section_index=0,source_offset=12,name=b'tail_label'))
    g=sr.Globals();g.labels=labels;g.label_count=1
    g.source_bodies=sr.SourceBodySet(bodies,3,3,None,0,0,C.cast(relocations,C.c_void_p),1,1,0,0,16,1)
    return g,(bodies,relocations,labels)


def test_raw_tail_relocation_and_label_payload_is_not_inferred_or_lost():
    dll=dc.cb._platform_file_dll(dc.ROOT);create=api(dll);g,keep=body_inputs();generation=Generation()
    assert create(C.byref(g),None,0,15,C.byref(generation))==0
    try:
        wire=encoded(dll,generation);value=json.loads(wire);raw,relocated,tail=value['body_units']
        assert raw['kind']==tail['kind']=='bytes' and 'selected_owner' not in raw and 'relocation' not in tail
        assert relocated['relocation']['target_addend']==-4
        assert relocated['relocation']['target_offset']==12
        assert relocated['relocation']['runtime_address']==0x100C
        assert value['globals']['labels'][0]['source_offset']==12
        assert value['symbols'][0]['name']=='tail_label'
        # No symbol definition means no fabricated name, even with identical
        # physical target coordinates. The older named generation stays exact.
        g.label_count=0;unlabelled=Generation()
        assert create(C.byref(g),None,0,15,C.byref(unlabelled))==0
        try:assert json.loads(encoded(dll,unlabelled))['symbols']==[]
        finally:dll.m68k_render_source_generation_destroy_v2(C.byref(unlabelled))
        keep[1][0].target_offset=0;keep[1][0].runtime_address=0
        keep[2][0].source_offset=0
        assert encoded(dll,generation)==wire
    finally:dll.m68k_render_source_generation_destroy_v2(C.byref(generation))


@pytest.mark.parametrize('change',['unknown','overlap','missing_relocation','wrong_fact_kind','different_relocation_site','missing_owner','uncovered','wrong_owner'])
def test_body_coverage_does_not_replace_typed_payload_and_unknown_guards(change):
    dll=dc.cb._platform_file_dll(dc.ROOT);create=api(dll);g,keep=body_inputs()
    if change=='unknown':g.source_bodies.complete=0
    elif change=='overlap':keep[0][1].source_offset=0
    elif change=='missing_relocation':keep[0][1].relocation_plus_one=0
    elif change=='wrong_fact_kind':keep[1][0].kind=8
    elif change=='different_relocation_site':keep[1][0].offset=0
    elif change=='missing_owner':keep[0][0].kind=5
    elif change=='uncovered':keep[0][2].source_size=6
    elif change=='wrong_owner':keep[0][0].section_index=1
    generation=Generation()
    assert create(C.byref(g),None,0,15,C.byref(generation))!=0
    assert generation.state==0 and not generation.globals.source_bodies.cells
    dll.m68k_render_source_generation_destroy_v2(C.byref(generation))


def test_selected_disjoint_sites_do_not_claim_the_intervening_body_domain(call_routine):
    from amiga_reversing.tools import source_symbol_program as symbols
    doc=call_routine.document();binding={k:doc[k] for k in ('member','input','context','backend_sha256')}
    dll=dc.cb._platform_file_dll(dc.ROOT)
    units=[u for u in doc['source_selections'] if u['source_offset'] in (8,18)]
    assert len(units)==2 and all(u['kind']=='instruction' for u in units)
    globals_={'labels':[],'declarations':[],'expressions':[]}
    disjoint=symbols._selected_native(globals_,units,dll,binding=binding)
    assert 'body_scope' not in disjoint and 'body_units' not in disjoint
    closed=symbols._selected_native(globals_,units[:1],dll,binding=binding)
    assert closed['body_scope']=={'schema':'accepted-source-bodies-v1','complete':True,'section':0,'start':8,'end':10}
    assert closed['body_units']==[]


def test_old_body_abi_refuses_before_passing_any_native_struct(call_routine):
    class OlderImage:
        def __getattr__(self,name):
            assert name=='m68k_render_source_generation_create_v2'
            raise AttributeError(name)
    old=OlderImage();document=call_routine.document()
    with pytest.raises(ValueError,match='body ABI differs'):
        sr.prepare_program(old,document)
    binding={k:document[k] for k in ('member','input','context','backend_sha256')}
    value=sr.AcceptedProgramInput(binding,sr.Globals(),None,0)
    with pytest.raises(ValueError,match='body ABI differs'):
        value.capture(old)
    sr.require_body_abi(dc.cb._platform_file_dll(dc.ROOT))
