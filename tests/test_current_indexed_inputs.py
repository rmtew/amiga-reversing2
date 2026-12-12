"""Normal saved native domains, including kills and joins, never policy echoes."""
from pathlib import Path
import pytest
from tests.restore_workflow.fixture import project_fixture,real_server,fresh_server
from tests.restore_workflow.run import Session
from tests.restore_workflow.cases import mutate,source,undo,clean_reopen_agreement

DOMAIN={'base_symbol':'_custom','index_register':'D0','stride':2,'index_values':[0,1]}


def observed(c,offset):
    rows=c.call('query',kind='instruction_inputs',source_offset=offset)
    assert rows['available']
    value=next(r for r in rows['items'] if r['register']=='A0')
    assert value['hardware_domain_available']
    assert value['struct_name'] is None and value['source_target'] is None
    return value


@pytest.mark.parametrize('body,offset,base,offsets,d0',[
    (' movea.l (a1),a0\n move.w (a0),d2\n',4,None,[],[0,1]),
    (' moveq #3,d0\n move.w (a0),d2\n',4,'_custom',[0,2],[3]),
    (' tst.w d7\n beq.s joined\n adda.w #2,a0\njoined:\n move.w (a0),d2\n',10,'_custom',[0,2,4],[0,1]),
    (' tst.w d7\n beq.s joined\n movea.l (a1),a0\njoined:\n move.w (a0),d2\n',8,None,[],[0,1]),
])
def test_native_indexed_input_kill_word_overwrite_and_merges(tmp_path,body,offset,base,offsets,d0):
    path=tmp_path/'domain.s';path.write_text(' SECTION code,code\n ORG $1000\n move.w (a0),d1\n'+body+' rts\n')
    with project_fixture(source_path=path) as f,real_server() as origin:
        c=Session(origin,f);c.call('state',migrate_current_definitions=True);before=source(c)
        # No input record is explicitly unavailable, never evidence of top.
        initial=c.call('query',kind='instruction_inputs',source_offset=0)
        assert initial['available'] is False and initial.get('reason')
        added=mutate(c,'target.code.hardware_indexed_input.add',{'hunk':0,'addr':0,'register':'A0',
            'hardware_indexed':DOMAIN,'note':'Explicit synthetic input assumption, not observed hardware.'})
        assert observed(c,0)['hardware_indexed']==DOMAIN
        shown=c.call('inspect',source_offset=0)
        assert shown['revision']==added['revision']
        assert shown['instructions']['items'][0]['bytes']==f['raw'][:2].hex()
        later=observed(c,offset)
        assert later['hardware_indexed'] is None
        assert later['hardware_domain']['base_symbol']==base
        assert later['hardware_domain']['byte_offsets']['values']==offsets
        assert later['hardware_domain']['data_registers']['D0']['values']==d0
        c.call('inspect',source_offset=offset)
        clean_reopen_agreement(c)
        with fresh_server() as (other,work):assert observed(Session(other,f),offset)==later
        assert not any(work.values())
        note=mutate(c,'comment.edit',{'text':'This unrelated note does not turn the declared domain into execution evidence.'},offset=offset,row_kind='instruction')
        assert observed(c,offset)==later
        undo(c,note['action'])
        removed=mutate(c,'target.code.register_seed.remove',{'register_seed_id':added['action']['register_seed']['register_seed_id']})
        withdrawn=c.call('query',kind='instruction_inputs',source_offset=0)
        assert not withdrawn['available'] or all(r.get('hardware_indexed') is None for r in withdrawn['items'])
        undo(c,removed['action']);assert observed(c,0)['hardware_indexed']==DOMAIN
        undo(c,added['action']);assert source(c)==before
        clean_reopen_agreement(c)
