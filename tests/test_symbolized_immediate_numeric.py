"""A scalar presentation does not turn a coincident data address into a pointer."""
import json
import subprocess
from pathlib import Path

import pytest

from amiga_reversing.disasm import c_backend
from amiga_reversing.disasm.binary_source import BinarySourceKind, RawAddressModel, RawBinarySource
from amiga_reversing.disasm.listing_context import listing_element_contexts
from amiga_reversing.disasm.manual_action_catalog import listing_catalog_manual_payload, listing_element_action_catalog

ROOT = Path(__file__).resolve().parents[1]
TEXT = ' SECTION code,code\n ORG $1000\n moveq #7,d0\n move.l #$1010,4(a6)\n rts\n dcb.b 4,0\n dc.l 0\n'


def collision(tmp_path):
    binary = tmp_path / 'collision.bin'
    original, _ = c_backend.assemble_platform_source_text_with_c_backend('amiga-raw', TEXT, output_path=binary)
    source = RawBinarySource(kind=BinarySourceKind.RAW_BINARY, path=binary,
        address_model=RawAddressModel.RUNTIME_ABSOLUTE, load_address=0x1000,
        entrypoint=0x1000, code_start_offset=0, display_path=str(binary), analysis_cache_path=tmp_path/'analysis')
    metadata = tmp_path/'metadata.json'
    policy = dict(target_type='program', seeded_entities=[dict(hunk=0,addr=16,end=20,name='coincidentData',type='data',unit='byte',seed_origin='manual_analysis',review_status='seeded',citation='Synthetic data owner')])
    metadata.write_text(json.dumps(policy))
    artifact = c_backend.build_listing_artifact_profile_from_binary_source(source, metadata_path=metadata)[2]
    try:
        row = next(r for r in artifact.addr_window_payload(addr=2,before=0,after=8)[0]['rows'] if r['kind']=='instruction' and r['start_offset']==2)
        element = next(e for e in listing_element_contexts(row) if e.get('operand_index')==0)
    finally:
        artifact.close()
    return source, metadata, policy, original, row, element


def test_symbolized_immediate_fixed_numeric_catalog_and_native_roundtrip(tmp_path):
    source, metadata, policy, original, row, element = collision(tmp_path)
    assert element['element_kind']=='symbol' and element['source_kind']=='immediate'
    actions = [a['action_id'] for a in listing_element_action_catalog(row,element) if a['action_id'].startswith('representation.')]
    assert actions == ['representation.hex','representation.binary','representation.character']
    kind, payload = listing_catalog_manual_payload(row,'representation.hex',element_context=element)
    r = payload['representation']
    assert kind=='create_manual_representation' and r['element_kind']=='immediate'
    assert (r['value'],r['operand_index'],r['width_bits'],r['element_id']) == (0x1010,0,32,element['element_id'])
    before = c_backend.render_project_source_with_c_backend(source,metadata_path=metadata)
    assert '#coincidentData' in before
    policy['manual_representations']=[r]
    metadata.write_text(json.dumps(policy))
    text = c_backend.render_project_source_with_c_backend(source,metadata_path=metadata)
    assert '#$1010' in text and '#coincidentData' not in text
    assert 'moveq.l #7,d0' in text and 'coincidentData:' in text
    assert c_backend.assemble_platform_source_text_with_c_backend('amiga-raw',text)[0]==original
    listing=tmp_path/'source.s';listing.write_text(text);out=tmp_path/'out.bin'
    run=subprocess.run([str(ROOT/'tools/vasmm68k_mot.exe'),'-quiet','-Fbin','-m68000','-o',str(out),str(listing)],capture_output=True,text=True)
    assert run.returncode==0,run.stderr
    assert out.read_bytes()==original


@pytest.mark.parametrize('kind',['absolute_address','displacement','branch_target','register'])
def test_non_immediate_symbols_do_not_offer_numeric_actions(kind):
    row=dict(kind='instruction',section_index=0,start_offset=0,end_offset=8,
             operand_parts=[dict(kind=kind,operand_index=0,symbol='aName',value=0x1010,width_bits=32,width_bytes=4)])
    e=listing_element_contexts(row)[0]
    assert not any(a['action_id'] in {'representation.hex','representation.binary','representation.character'} for a in listing_element_action_catalog(row,e))
    with pytest.raises(ValueError,match='not valid for context'):
        listing_catalog_manual_payload(row,'representation.hex',element_context={**e,'source_kind':'immediate'})


def test_symbolized_numeric_recanonicalizes_and_rejects_style_override(tmp_path):
    _,_,_,_,row,e=collision(tmp_path)
    _,payload=listing_catalog_manual_payload(row,'representation.hex',element_context={**e,'value':123,'width_bits':8,'source_kind':'branch_target'})
    assert payload['representation']['value']==0x1010 and payload['representation']['width_bits']==32
    _,payload=listing_catalog_manual_payload(row,'representation.hex',element_context={'element_id':e['element_id']})
    assert payload['representation']['element_kind']=='immediate' and payload['representation']['value']==0x1010
    _,payload=listing_catalog_manual_payload(row,'representation.hex',element_context={**e,'element_kind':'immediate','value':123})
    assert payload['representation']['value']==0x1010
    with pytest.raises(ValueError,match='fixed representation'):
        listing_catalog_manual_payload(row,'representation.hex',element_context=e,parameters={'representation':'symbol','symbol':'fake'})
    with pytest.raises(ValueError,match='not available'):
        listing_catalog_manual_payload(row,'representation.hex',element_context={**e,'element_id':'missing'})


def test_scoped_numeric_history_stale_context_and_replay(tmp_path,monkeypatch):
    from tests import test_disk_set_state as state
    from tests.test_scoped_scalar_arrays import snapshot
    from tests.test_scoped_record_arrays import metadata
    original_fixture=state.fixture
    def fixture(folder,**unused):
        scoped_text=TEXT.replace(' moveq #7,d0',' bra.b scalar\n rts\nscalar:').replace(' dcb.b 4,0',' dcb.b 2,0')
        data,_=c_backend.assemble_platform_source_text_with_c_backend('amiga-raw',scoped_text)
        project,target,paths,manifest=original_fixture(folder,main_data=data,main_text=scoped_text)
        path=target/manifest['members'][0]['analysis']['metadata']['path']
        policy=json.loads(path.read_bytes())
        policy['seeded_entities']=[dict(hunk=0,addr=16,end=20,name='coincidentData',type='data',unit='byte',seed_origin='manual_analysis',review_status='seeded',citation='Synthetic data owner')]
        path.write_text(json.dumps(policy))
        return project,target,paths,manifest
    monkeypatch.setattr(state,'fixture',fixture)
    _,target,_,call=state.editable(tmp_path,monkeypatch,source_labels=[dict(hunk=0,addr=4,name='packedScalarStore',seed_origin='manual_analysis',review_status='seeded',citation='Known synthetic fixture entry')])
    before=(target/'main.s').read_bytes();sibling=(target/'overlay.s').read_bytes()
    selected=call('inspect',source_offset=4,row_kind='instruction')
    # Select the native element, never fabricate a literal locator from a symbol.
    row=selected['row'] if 'row'in selected else selected['rows'][0]
    e=next(e for e in listing_element_contexts(row) if e.get('operand_index')==0)
    selected=call('inspect',source_offset=4,row_kind='instruction',element_id=e['element_id'])
    request=state.data_request(selected,'representation.hex',{})
    unchanged=snapshot(target)
    for bad in [
        {**request,'expected_revision':'0'*64},
        {**request,'parameters':{'representation':'symbol','symbol':'wrong'}},
        {**request,'context':{**request['context'],'element_id':'missing'}},
        {**request,'context':{**request['context'],'locator':{**request['context']['locator'],'end_offset':14}}},
    ]:
        with pytest.raises((ValueError,RuntimeError)):call('interpret',**bad)
        assert snapshot(target)==unchanged
    with pytest.raises((ValueError,RuntimeError)):call('interpret',member='overlay',**request)
    assert snapshot(target)==unchanged
    saved=call('interpret',**request)
    assert saved['verification']['media_exact'] and b'#$1010'in(target/'main.s').read_bytes()
    r=metadata(target)['manual_representations'][-1]
    assert r['operand_index']==0 and r['element_kind']=='immediate'
    journal=(target/'analysis/main.manual_actions.jsonl').read_text()
    assert '"value":4112' in journal.replace(' ','')
    frozen=snapshot(target)
    with pytest.raises(ValueError,match='revision'):call('interpret',**request)
    assert snapshot(target)==frozen
    action=saved['actions'][0]['action_id']
    undone=call('rollback',expected_revision=saved['revision'],action_id=action)
    assert (target/'main.s').read_bytes()==before
    redone=call('rollback',expected_revision=undone['revision'],action_id=action,redo=True)
    assert call('regenerate',expected_revision=redone['revision'])['verification']['media_exact']
    assert b'#$1010'in(target/'main.s').read_bytes() and (target/'overlay.s').read_bytes()==sibling


def test_numeric_presentation_refuses_relocation_bearing_instruction(tmp_path):
    from amiga_reversing.disasm.binary_source import HunkFileBinarySource
    binary=tmp_path/'reloc.hunk'
    data,_=c_backend.assemble_platform_source_text_with_c_backend('amiga-hunk',
        ' SECTION code,code\n move.l #data,4(a6)\n rts\n nop\n SECTION data,data\ndata: dc.l 0\n',output_path=binary)
    source=HunkFileBinarySource(kind=BinarySourceKind.HUNK_FILE,path=binary,display_path=str(binary),analysis_cache_path=tmp_path/'analysis')
    meta=tmp_path/'metadata.json';meta.write_text(json.dumps(dict(target_type='program')))
    baseline=c_backend.render_project_source_with_c_backend(source,metadata_path=meta)
    assert c_backend.assemble_platform_source_text_with_c_backend('amiga-hunk',baseline)[0]==data
    meta.write_text(json.dumps(dict(target_type='program',manual_representations=[dict(hunk=0,addr=0,end=8,style='hex',element_kind='immediate',operand_index=0)])))
    with pytest.raises(RuntimeError):c_backend.render_project_source_with_c_backend(source,metadata_path=meta)


def test_authored_sdk_symbol_to_numeric_preserves_both_journal_entries(tmp_path):
    from tests.test_platform_constant_representation import literal_fixture
    from amiga_reversing.disasm.effective_metadata import effective_metadata_file
    from amiga_reversing.disasm.manual_actions import ManualActionKind, append_manual_actions, manual_action_log_path
    source, original=literal_fixture(tmp_path,64)
    def select():
        with effective_metadata_file(tmp_path) as meta:
            artifact=c_backend.build_listing_artifact_profile_from_binary_source(source,metadata_path=meta)[2]
        try:
            row=next(r for r in artifact.addr_window_payload(addr=0,before=0,after=4)[0]['rows'] if r['kind']=='instruction'and r['start_offset']==0)
            return row,next(e for e in listing_element_contexts(row) if e.get('operand_index')==0)
        finally:artifact.close()
    row,e=select()
    kind,payload=listing_catalog_manual_payload(row,'representation.symbol',element_context=e,parameters={'symbol':'INTF_BLIT'})
    append_manual_actions(tmp_path,binary_source=source,actions=[(ManualActionKind(kind),payload)])
    journal=manual_action_log_path(tmp_path).read_bytes()
    row,e=select()
    assert e['element_kind']=='symbol' and e['symbol']=='INTF_BLIT'
    kind,payload=listing_catalog_manual_payload(row,'representation.hex',element_context=e)
    append_manual_actions(tmp_path,binary_source=source,actions=[(ManualActionKind(kind),payload)])
    assert manual_action_log_path(tmp_path).read_bytes().startswith(journal)
    with effective_metadata_file(tmp_path) as meta:
        text=c_backend.render_project_source_with_c_backend(source,metadata_path=meta)
    assert '#$40' in text and '#INTF_BLIT' not in text
    assert c_backend.assemble_platform_source_text_with_c_backend('amiga-raw',text)[0]==original
