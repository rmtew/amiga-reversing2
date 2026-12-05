"""A typed BYTE field keeps prior ASCII presentation without changing its type."""

import pytest

from tests.test_disk_set_state import editable, data_request
from tests.test_scoped_record_arrays import metadata


@pytest.mark.parametrize('payload', [b'Hello   ', b'A"\\\r\n\x7fZ!'])
def test_record_ascii_payload_uses_existing_escaping_and_exact_media_gate(tmp_path, monkeypatch, payload):
    imported = dict(hunk=0, addr=8, end=17, type='data', subtype='string', unit='byte',
                    encoding='ascii', seed_origin='manual_analysis', review_status='seeded',
                    source_id='imported-analysis', citation='Retained ASCII payload and terminator')
    _, target, _, call = editable(tmp_path, monkeypatch,
        record_data=bytes.fromhex('000a005a')+payload+b'\0\xa5', record_imports=[imported])
    old_import = (target/'analysis/main.target_metadata.json').read_bytes()
    fields = [dict(name=n, type=t, offset=o, size=w) for n,t,o,w in
              [('x','WORD',0,2),('y','WORD',2,2),('payload','BYTE',4,8),
               ('nul','BYTE',12,1),('reserved','BYTE',13,1)]]
    selected = call('inspect', source_offset=4, end_offset=18, row_kind='data')
    result = call('interpret', **data_request(selected,'range.data_block.layout.create',dict(
        name='noticeData',default_unit='byte',record=dict(record_type='Message',record_size=14,
        record_count=1,record_stride=14,fields=fields,field_presentation=True))))
    text = (target/'main.s').read_text()
    assert '"Hello   "' in text if payload.startswith(b'Hello') else '"A",$22,$5C' in text
    if not payload.startswith(b'Hello'): assert '$7F,"Z!"' in text
    assert '$00' in text and '$A5' in text
    assert result['verification']['media_exact'] and result['verification']['all_placement_coverage']
    m = metadata(target)
    assert [{k:f[k]for k in ('name','type','offset','size')}for f in next(x for x in m['custom_structs']if x['name']=='Message')['fields']] == fields
    assert (target/'analysis/main.target_metadata.json').read_bytes() == old_import
    call('regenerate',expected_revision=result['revision'])
    assert (target/'main.s').read_text() == text



@pytest.mark.parametrize('variant', ['no_encoding', 'other_encoding'])
def test_typed_field_never_guesses_text_or_overrides_an_encoding(tmp_path, monkeypatch, variant):
    old = dict(hunk=0, addr=8, end=17, type='data', subtype='string', unit='byte',
               encoding='ascii',seed_origin='manual_analysis',review_status='seeded',citation='Retained span')
    if variant=='no_encoding':old['encoding']=None
    if variant=='other_encoding':old['encoding']='utf-8'
    if variant=='partial':old['end']=15
    _,target,_,call=editable(tmp_path,monkeypatch,
        record_data=bytes.fromhex('000a005a')+b'Hello   '+b'\0\xa5',record_imports=[old])
    field_type='WORD' if variant=='word_field' else 'BYTE'
    fields=[dict(name=n,type=t,offset=o,size=w)for n,t,o,w in
            [('x','WORD',0,2),('y','WORD',2,2),('payload',field_type,4,8),('tail','BYTE',12,2)]]
    selected=call('inspect',source_offset=4,end_offset=18,row_kind='data')
    saved=call('interpret',**data_request(selected,'range.data_block.layout.create',dict(
        name='noticeData',default_unit='byte',record=dict(record_type='Message',record_size=14,
        record_stride=14,record_count=1,fields=fields,field_presentation=True))))
    assert '"Hello' not in (target/'main.s').read_text()
    assert saved['verification']['media_exact']


def test_referenced_interior_payload_label_still_splits_quoted_text(tmp_path,monkeypatch):
    from tests import test_disk_set_state as disk
    original=disk.fixture
    # BRA to LEA dataSuffix(PC),A0; RTS; retain the fixture RTS view at +2. The real data reference, not a forced code
    # root, makes the native renderer retain an interior payload label.
    data=bytes.fromhex('60024e7541fa000b4e75000a005a')+b'Hello   \0\xa5'
    text=' SECTION code,code\n ORG $1000\n bra.b useSuffix\n rts\nuseSuffix:\n lea dataSuffix(pc),a0\n rts\n dc.w 10,90\n dc.b "Hel"\ndataSuffix:\n dc.b "lo   ",0,$a5\n'
    def fixture(path,**kwargs):
        return original(path,**{**kwargs,'main_data':data,'main_text':text})
    monkeypatch.setattr(disk,'fixture',fixture)
    imported=dict(hunk=0,addr=14,end=23,type='data',subtype='string',unit='byte',encoding='ascii',
                  seed_origin='manual_analysis',review_status='seeded',citation='Retained ASCII extent')
    _,target,_,call=disk.editable(tmp_path,monkeypatch,record_data=data[10:],record_imports=[imported])
    fields=[dict(name=n,type=t,offset=o,size=w)for n,t,o,w in
            [('x','WORD',0,2),('y','WORD',2,2),('payload','BYTE',4,8),('nul','BYTE',12,1),('tail','BYTE',13,1)]]
    selected=call('inspect',source_offset=10,end_offset=24,row_kind='data')
    result=call('interpret',**data_request(selected,'range.data_block.layout.create',dict(
        name='noticeData',default_unit='byte',record=dict(record_type='Message',record_size=14,
        record_stride=14,record_count=1,fields=fields,field_presentation=True))))
    source=(target/'main.s').read_text()
    assert '"Hel"' in source and '"lo   "' in source
    assert result['verification']['media_exact']
