"""The bounded layout kernel must agree with independent full analysis."""
import contextlib
import copy
import tempfile
from pathlib import Path

import pytest

from amiga_reversing.disasm.restoration_current import admit, open_current
from amiga_reversing.tools import definition_checkpoint as dc
from amiga_reversing.tools import definition_routine_inputs as routines
from amiga_reversing.tools.definition_revisions import _pin_decoder
from tests.restore_workflow.fixture import ROOT, nominal_pair_metadata, project_fixture


def native_case(text):
    with tempfile.TemporaryDirectory() as folder:
        path=Path(folder)/'fixture.s';path.write_text(' SECTION code,code\n ORG $1000\n'+text)
        with project_fixture(source_path=path,metadata_fields=nominal_pair_metadata()) as fixture:
            admit(fixture['root'],project_root=ROOT)
            current=open_current(fixture['root'],project_root=ROOT)
            yield current


@pytest.mark.parametrize('change',['remove','rename','add_miss'])
def test_layout_projection_retracts_and_resolves_actual_operand_like_clean(change):
    text=' move.w 2(a0),d0\n rts\n'
    metadata=nominal_pair_metadata()
    if change=='add_miss':metadata['custom_structs'][0]['fields']=[]
    with tempfile.TemporaryDirectory() as folder:
        path=Path(folder)/'fixture.s';path.write_text(' SECTION code,code\n ORG $1000\n'+text)
        with project_fixture(source_path=path,metadata_fields=metadata) as fixture:
            admit(fixture['root'],project_root=ROOT);current=open_current(fixture['root'],project_root=ROOT)
            document=current.document();types=document['policy']['custom_structs'];new=copy.deepcopy(types)
            if change=='remove':new[0]['fields']=[]
            elif change=='rename':new[0]['fields'][0]['name']='replacement'
            else:new[0]['fields']=[{'name':'second','offset':2,'type':'WORD','size':2}]
            dll,_=_pin_decoder(document['backend_sha256'])
            units=[u for u in document['source_selections'] if u['kind']=='instruction']
            result=routines._native(current.raw,units,types,[{'register':'A0','struct_name':'Pair'}],[],dll,candidate_types=new)
            candidate={**document['policy'],'custom_structs':new}
            clean,artifact,_=dc.migrate(fixture['original'],candidate,member=document['member'],source_revision='clean-layout-kernel',
                load_address=0x1000,entry_address=0x1000,capture_source_definitions=True)
            with contextlib.closing(artifact):
                assert [r['instruction_definition'] for r in result['instructions']]==[u['instruction_definition'] for u in clean['source_selections'] if u['kind']=='instruction']
                assert result['candidate_type_globals']['expressions']==clean['source_globals']['expressions']
                assert result['candidate_type_globals']['declarations']==[d for d in clean['source_globals']['declarations'] if d['kind']==3]
            assert result['end']==6 and result['nodes']==2 and result['decoded_candidates']==2
            assert result['total_visits']>=2 and result['definition_materializations']>=2


@pytest.mark.parametrize('text',[
    ' move.w d0,2(a0)\n rts\n',
    ' move.w 2(a0),d0\n bsr.w helper\n rts\nhelper:\n rts\n',
    ' move.w 2(a0),d0\n bne.w finish\nfinish:\n rts\n',
    ' movea.l a1,a0\n move.w 2(a0),d0\n rts\n',
])
def test_nonclosed_effects_are_not_silently_treated_as_empty(text):
    for current in native_case(text):
        types=current.value('policy/custom_structs');candidate=copy.deepcopy(types);candidate[0]['fields']=[]
        units=[u for u in current.value('source_selections') if u['kind']=='instruction']
        dll,_=_pin_decoder(current.manifest['header']['backend_sha256'])
        with pytest.raises(ValueError,match='requires wider|refused'):
            routines._native(current.raw,units,types,[{'register':'A0','struct_name':'Pair'}],[],dll,candidate_types=candidate)


@pytest.mark.parametrize('text',[
    ' move.w 2(a0),d0\n addq.w #1,2(a0)\n rts\n',
    ' move.w 2(a0)+,d0\n rts\n',
])
def test_destructive_or_updating_reads_need_wider_analysis(text):
    # Postincrement is encoded as (a0)+, without a displacement.
    text=text.replace('2(a0)+','(a0)+')
    for current in native_case(text):
        types=current.value('policy/custom_structs');candidate=copy.deepcopy(types);candidate[0]['fields']=[]
        units=[u for u in current.value('source_selections') if u['kind']=='instruction']
        dll,_=_pin_decoder(current.manifest['header']['backend_sha256'])
        with pytest.raises(ValueError,match='requires wider|refused'):
            routines._native(current.raw,units,types,[{'register':'A0','struct_name':'Pair'}],[],dll,candidate_types=candidate)
