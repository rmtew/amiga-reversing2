"""Actual declared static may-read effects and joined physical consumers.

Authored effects retain their existing trust: these tests do not prove a
runtime callee's implementation. They prove complete analysis/publication of
that nonempty input, alongside actual source stores and external readers.
"""
import contextlib
import copy
import json
import shutil
import tempfile
from pathlib import Path
from threading import Event

import pytest

from amiga_reversing.tools import definition_checkpoint as dc, definition_resources as resources
from amiga_reversing.tools import definition_region_storage as regions
from tests.restore_workflow.fixture import ROOT,fixture_backend,project_fixture,real_server,fresh_server
from tests.restore_workflow.cases import OperationRefusal
from tests.restore_workflow.scope import measured,set_phase
from tests.restore_workflow.index_budget import violations
from tests.test_restore_caller_session import shared_storage_subsystem
from tests.test_restore_region_call_contracts import replace_contract
from tests.test_restore_append_region_frontier import Client,admit,contract,withdrawn,annotation,oracle,read_current,require_frontier
from tests.test_restore_authored_identity import change


@contextlib.contextmanager
def effect_case(tmp_path,disk,code=0,owners=0,*,dormant=False):
    text,metadata,start,_=shared_storage_subsystem(code,0,cyclic=True,outside=True,call_first=True)
    cell=metadata['absolute_storage_slots'][0]['address']-0x1000
    metadata['function_summaries'][-1]['effects']['memory']={'state':'explicit','effects':[
        {'kind':'read','subject':{'kind':'static_storage','section_index':0,'offset':cell}}]}
    outside=next(r for r in metadata['seeded_code_entrypoints'] if r['name']=='outside_reader')
    outside['source_locator']='ManualSeed:external-effect-reader'
    new_reader=None
    if dormant:
        raw,_=dc.cb.assemble_platform_source_text_with_c_backend('amiga-raw',text,project_root=ROOT)
        new_reader=len(raw)
        text+='new_external_reader: movea.l $102A.w,a2\n move.w 2(a2),d6\n rts\n'
    if not disk:
        path=tmp_path/'external-read.s';path.write_text(text)
        with project_fixture(source_path=path,metadata_fields=metadata) as f:
            if dormant:f['new_reader']=new_reader
            yield f,start,cell
        return
    from tests.test_disk_set import fixture as make_disk
    raw,_=dc.cb.assemble_platform_source_text_with_c_backend('amiga-raw',text,project_root=ROOT)
    target=Path(tempfile.mkdtemp(prefix='restore_external_effect_',dir=ROOT/'targets'));target.rmdir()
    try:
        _,target,paths,_=make_disk(tmp_path,project_root=ROOT,target_name=target.name,main_text=text,
            main_data=raw,main_metadata=metadata,return_offset=start,extra_owners=owners)
        original=tmp_path/'main.bin';original.write_bytes(raw)
        yield {'root':target,'target':target.name,'original':original,'media_paths':paths,'raw':raw,'start':start,
            **({'new_reader':new_reader} if dormant else {})},start,cell
    finally:shutil.rmtree(target,ignore_errors=True)


def view(c,offset,revision=None):
    return c.call('inspect',source_offset=offset,expected_revision=revision or c.call('state')['revision'],
        read_scope='current',include_outgoing_references=True)


class OwnerClient(Client):
    def __init__(self,origin,fixture,owner):
        super().__init__(origin,fixture);self.owner=owner
    def call(self,operation,**parameters):
        return super().call(operation,**{'member_id':self.owner,**parameters})


def read_claims(native,phase):
    return [r for r in native['effect_contract'][phase]['rows'] if r['operation']==4]


@pytest.mark.parametrize('disk,code,owners',[(False,0,0),(False,64,0),(True,0,0),(True,0,64)])
def test_nonempty_effect_retracts_and_rejoins_real_outside_consumers(tmp_path,disk,code,owners,monkeypatch,record_property):
    with fixture_backend('append-first'),effect_case(tmp_path,disk,code,owners) as (f,s,cell),real_server() as origin:
        c=Client(origin,f);base=admit(c);before=view(c,s+44,base);old=contract(c,s)
        with resources.operation():record=read_current(f).value('source_routine_boundaries/'+f'{s:08x}')
        assert 'region_storage' in record,record.get('region_storage_refusal')
        recipe=record['region_storage']
        assert recipe['readers'] and f'{s+40:08x}' in recipe['readers']
        allowed=[(recipe['region']['start'],recipe['region']['end'])]+[(r['start'],r['end']) for r in recipe['readers'].values()]
        assert old['effects']['memory']['effects'][0]['subject']['offset']==cell
        assert 'Pair_second' in before['source_definition_row']['text']
        actions=[];samples=[]
        killed=withdrawn(old)
        empty=copy.deepcopy(old);empty['effects']['memory']['effects']=[]
        prior=old
        for name,value in [('withdraw',killed),('rejoin',old),('remove_read',empty),('restore_read',old)]:
            from amiga_reversing.tools.definition_append_store import AppendStore
            read=AppendStore.value;foreign=[]
            def selected(store,key,reference,**kw):
                if '\x1fr\x1faccepted_source_program\x1f' in key:
                    off=int(key.rsplit(':',1)[1],16)
                    if not any(a<=off<b for a,b in allowed):foreign.append(off)
                return read(store,key,reference,**kw)
            with monkeypatch.context() as local,measured(read_sets=True,allocation_counts=True) as work:
                require_frontier(local);local.setattr(AppendStore,'value',selected)
                set_phase('nonempty_'+name+'_save');saved=replace_contract(c,s,value)
                set_phase('nonempty_'+name+'_current')
                rows=[view(c,offset,saved['revision']) for offset in (s+26,s+44)]
            assert not foreign,foreign
            assert saved['job']['scope']=='owned_region_storage_outputs'
            for row in rows:
                assert ('Pair_second' in row['source_definition_row']['text'])==(name!='withdraw')
                assert ('Pair_second' in str(row['outgoing_references']['items']))==(name!='withdraw')
                assert row['revision']==row['outgoing_references']['revision']==saved['revision']
            native=saved['job']['reconciliation']['ordinary_work']['native_work'][0]
            for phase in ('before','after'):
                claims=read_claims(native,phase)
                expected=[{'section':0,'site':s,'domain':'canonical_memory','state':'known',
                    'operation':4,'operand':1,'target_section':0,'target':cell,'width':0}] if (prior if phase=='before' else value)['effects']['memory']['effects'] else []
                assert claims==expected,claims
            ordinary=saved['job']['reconciliation']['ordinary_work']
            assert ordinary['whole_owner_document_materialized'] is False
            assert 0<ordinary['native_allocation_calls']<=350
            assert 0<ordinary['native_allocation_requested_bytes']<=2768552
            assert not violations(work),violations(work)
            oracle(f)
            prior=value
            actions.append(saved['actions'][0]);samples.append({'phase':name,'ordinary':ordinary,'native':native,'work':work})
        held=c.call('inspect',source_offset=s+44,expected_revision=base,read_scope='held_revision',
            definition_root_pin=before['definition_root_pin'],include_outgoing_references=True)
        assert held['source_definition_row']==before['source_definition_row']
        proof=None
        if not code and not owners:
            proof=c.call('verify',expected_revision=c.call('state')['revision'])
            assert proof['exact']
            if disk:
                assert proof['coverage']['complete'] and proof['coverage']['independent_redecode']
                assert set(proof['members'])=={'main','overlay','palette','return_view'}
                assert all(proof['members'][n]['native_exact'] and proof['members'][n]['vasm_exact']
                    for n in ('main','overlay','palette'))
                alias=proof['members']['return_view']
                assert alias['kind']=='assembled_owner_slice' and alias['owner']=='main' and alias['offset']==s
                assert all(p['whole_file_exact'] for p in proof['media'].values())
            else:
                assert proof['framework_exact'] and proof['oracle']['comparison_level']=='oracle.full_file_match'
        with fresh_server() as (fresh,replay):
            cold=Client(fresh,f)
            assert 'Pair_second' in view(cold,s+44)['source_definition_row']['text']
            for action in reversed(actions):cold.call('rollback',expected_revision=cold.call('state')['revision'],action_id=action['action_id'])
            assert cold.call('state')['revision']==base
        assert not any(replay.values())
        record_property('nonempty_effect',json.dumps({'disk':disk,'code':code,'owners':owners,'samples':samples,'frozen':proof}))


@pytest.mark.parametrize('disk',[False,True])
@pytest.mark.parametrize('rival',['note','shared_input','remove_reader'])
def test_nonempty_effect_overlap_preserves_foreground_and_exact_inverse(tmp_path,disk,rival,monkeypatch):
    with fixture_backend('append-first'),effect_case(tmp_path,disk) as (f,s,cell),real_server() as origin:
        a,b=Client(origin,f),Client(origin,f);base=admit(a);old=contract(a,s)
        produce=regions.evaluate;entered,release=Event(),Event();jobs=[]
        def owned(*args,**kw):
            result=produce(*args,**kw)
            if args[2]['start']==s and not jobs:
                jobs.append(True);entered.set();assert release.wait(30)
            return result
        with monkeypatch.context() as local:
            local.setattr(regions,'evaluate',owned)
            pending=replace_contract(a,s,withdrawn(old),pending=True)
            try:
                assert entered.wait(20)
                assert view(b,s+44,base)['current_evidence']
                if rival=='note':
                    peer=OwnerClient(origin,f,'overlay') if disk else b
                    foreground=annotation(peer,0 if disk else s+44,'Foreground external-effect note.')
                elif rival=='shared_input':foreground=change(b,s,'target.code.register_seed.add',{'hunk':0,'addr':s,'register':'A1','struct_name':'Other'})
                else:foreground=change(b,s,'target.seed.remove',{'seed_id':'external-effect-reader'})
                assert not release.is_set()
            finally:release.set()
            if rival!='note':
                with pytest.raises(OperationRefusal,match='conflict|changed|dependency|ownership'):a.complete(pending)
                assert a.call('state')['revision']==foreground['revision']
            else:
                saved=a.complete(pending)
                assert saved['job']['discarded_work']==saved['job']['retried_work']==0
                assert 'Foreground external-effect note.' in str(view(peer,0 if disk else s+44))
                with fresh_server() as (fresh,replay):
                    cold=Client(fresh,f)
                    cold.call('rollback',expected_revision=cold.call('state')['revision'],action_id=saved['actions'][0]['action_id'])
                    assert cold.call('state')['revision']==foreground['revision']
                    note_reader=OwnerClient(fresh,f,'overlay') if disk else cold
                    assert 'Foreground external-effect note.' in str(view(note_reader,0 if disk else s+44))
                assert not any(replay.values())
        oracle(f)


@pytest.mark.parametrize('damage',['missing','wrong_target','duplicate'])
def test_nonempty_effect_requires_complete_native_subject_claims(tmp_path,damage,monkeypatch):
    with fixture_backend('append-first'),effect_case(tmp_path,False) as (f,s,cell),real_server() as origin:
        c=Client(origin,f);base=admit(c);native=__import__('amiga_reversing.tools.definition_type_scopes',fromlist=['region_bundle']);call=native.region_bundle
        def incomplete(*args,**kw):
            result=call(*args,**kw);rows=result['effect_contract']['after']['rows'];read=next(r for r in rows if r['operation']==4)
            if damage=='missing':rows.remove(read)
            elif damage=='wrong_target':read['target']+=1
            else:rows.append(copy.deepcopy(read))
            return result
        with monkeypatch.context() as local:
            require_frontier(local);local.setattr(native,'region_bundle',incomplete)
            with pytest.raises(OperationRefusal,match='effect|subject|ambiguous'):replace_contract(c,s,withdrawn(contract(c,s)))
        assert c.call('state')['revision']==base


@pytest.mark.parametrize('disk',[False,True])
def test_new_actual_reader_invalidates_external_effect_frontier(tmp_path,disk,monkeypatch):
    with fixture_backend('append-first'),effect_case(tmp_path,disk,dormant=True) as (f,s,cell),real_server() as origin:
        a,b=Client(origin,f),Client(origin,f);base=admit(a);entry=f['new_reader']
        # Inspect selects instructions; a raw, unadmitted tail is an explicit
        # normal-route absence, not a fabricated empty instruction result.
        with pytest.raises(OperationRefusal,match='no accepted rendered instruction'):
            view(a,entry)
        produce=regions.evaluate;entered,release=Event(),Event();jobs=[]
        def owned(*args,**kw):
            result=produce(*args,**kw)
            if args[2]['start']==s and not jobs:
                jobs.append(True);entered.set();assert release.wait(30)
            return result
        with monkeypatch.context() as local:
            local.setattr(regions,'evaluate',owned)
            pending=replace_contract(a,s,withdrawn(contract(a,s)),pending=True)
            try:
                assert entered.wait(20)
                born=change(b,s,'target.code.seed',{'hunk':0,'addr':entry,'name':'new_external_reader'})
                current=view(b,entry+4,born['revision'])
                assert 'Pair_second' in current['source_definition_row']['text']
                assert 'Pair_second' in str(current['outgoing_references']['items'])
                assert not release.is_set()
            finally:release.set()
            with pytest.raises(OperationRefusal,match='conflict|changed|dependency|ownership'):a.complete(pending)
        assert a.call('state')['revision']==born['revision']
        oracle(f)
        with fresh_server() as (fresh,replay):
            c=Client(fresh,f)
            assert 'Pair_second' in view(c,entry+4)['source_definition_row']['text']
            c.call('rollback',expected_revision=c.call('state')['revision'],action_id=born['action']['action_id'])
            assert c.call('state')['revision']==base
        assert not any(replay.values())


@pytest.mark.parametrize('disk',[False,True])
def test_mutable_external_effect_save_and_changed_original_refusal(tmp_path,disk,monkeypatch):
    with fixture_backend('append-first'),effect_case(tmp_path,disk) as (f,s,cell),real_server() as origin:
        c=Client(origin,f)
        base=c.call('state',migrate_current_definitions=True,storage_backend='append-first')['revision']
        old=contract(c,s)
        with monkeypatch.context() as local,measured(read_sets=True,allocation_counts=True) as work:
            require_frontier(local)
            saved=replace_contract(c,s,withdrawn(old))
            current=view(c,s+44,saved['revision'])
        assert 'Pair_second' not in current['source_definition_row']['text']
        assert 'Pair_second' not in str(current['outgoing_references']['items'])
        assert saved['job']['scope']=='owned_region_storage_outputs' and not violations(work)
        c.call('rollback',expected_revision=c.call('state')['revision'],action_id=saved['actions'][0]['action_id'])
        assert c.call('state')['revision']==base
        original=Path(next(iter(f['media_paths'].values()))) if disk else f['original']
        with original.open('rb') as handle:
            handle.seek(-1,2);tail=handle.read(1)
        produce=regions.evaluate;changed=[]
        def staged(*args,**kw):
            result=produce(*args,**kw)
            if args[2]['start']==s and not changed:
                with original.open('r+b') as handle:
                    handle.seek(-1,2);handle.write(bytes([tail[0]^1]));handle.flush()
                changed.append(True)
            return result
        try:
            with monkeypatch.context() as local:
                require_frontier(local);local.setattr(regions,'evaluate',staged)
                with pytest.raises(OperationRefusal,match='input|original|media|changed|sha256|byte'):
                    replace_contract(c,s,withdrawn(old))
        finally:
            with original.open('r+b') as handle:handle.seek(-1,2);handle.write(tail)
        assert changed and c.call('state')['revision']==base
        with fresh_server() as (fresh,replay):
            cold=Client(fresh,f)
            assert cold.call('state')['revision']==base
            assert 'Pair_second' in view(cold,s+44)['source_definition_row']['text']
        assert not any(replay.values())


@pytest.mark.parametrize('disk',[False,True])
@pytest.mark.parametrize('domain',['unknown','alias','escape','foreign'])
def test_unclosed_external_effect_cannot_publish_as_bounded(tmp_path,disk,domain,monkeypatch):
    with fixture_backend('append-first'),effect_case(tmp_path,disk) as (f,s,cell),real_server() as origin:
        c=Client(origin,f);admit(c);note=annotation(c,s+44,'Keep accepted foreground.');base=note['revision'];value=withdrawn(contract(c,s))
        if domain=='unknown':value['effects']['memory']={'state':'unknown'}
        elif domain=='alias':value['effects']['memory']['effects']=[{'kind':'read','subject':{'kind':'input','input_index':0}}];value['inputs']=[{'location':{'kind':'register','register':'A0','width':4},'value_kind':'abi_pointer'}]
        elif domain=='escape':value['effects']['escapes']={'state':'explicit','escapes':[{'source_kind':'input','source_location':{'kind':'register','register':'A0','width':4},'sink_subject':{'kind':'abstract_region','region_id':'external'}}]};value['inputs']=[{'location':{'kind':'register','register':'A0','width':4},'value_kind':'abi_pointer'}]
        else:value['effects']['memory']['effects'][0]['subject']['section_index']=1
        with monkeypatch.context() as local:
            require_frontier(local)
            with pytest.raises(OperationRefusal):replace_contract(c,s,value)
        assert c.call('state')['revision']==base
        assert 'Keep accepted foreground.' in str(view(c,s+44))
