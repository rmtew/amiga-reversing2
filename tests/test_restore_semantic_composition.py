"""Normal clients, native-owned outputs and real compatible/conflicting inputs."""
import contextlib
import threading

import pytest

from tests.restore_workflow.fixture import ROOT,SOURCE,project_fixture,real_server
from tests.restore_workflow.run import Session
from tests.restore_workflow.cases import mutate,source,clean_reopen_agreement,OperationRefusal
from tests.restore_workflow.concurrency import owner_jobs,prepare_owner_jobs
from tests.restore_workflow.scope import measured,set_phase
from amiga_reversing.tools import definition_checkpoint as dc


@contextlib.contextmanager
def subsystem(tmp_path,code=0,storage=0):
    text=SOURCE.with_name('two-owners.s').read_text();entries=[];entities=[]
    for n in range(code):
        entries.append({'hunk':0,'addr':46+4*n,'name':'extra_'+str(n),'seed_origin':'manual_analysis',
            'review_status':'seeded','citation':'Unrelated explicit public routine.'})
        text+=' moveq #0,d7\n rts\n'
    for n in range(storage):
        start=46+4*code+4*n
        entities.append({'type':'data','hunk':0,'addr':start,'end':start+4,'unit':'long','subtype':'raw',
            'name':'storage_'+str(n),'seed_origin':'manual_analysis','review_status':'seeded','citation':'Unrelated literal extent.'})
        text+=' dc.l 0\n'
    path=tmp_path/('composition_'+str(code)+'_'+str(storage)+'.s');path.write_text(text)
    with project_fixture(source_path=path,metadata_fields={'seeded_code_entrypoints':entries,'seeded_entities':entities}) as f:
        f['offsets']={'entry':0,'call':16,'helper':24,'records':30,'candidate':38,'receiver':42}
        yield f


class ObservedSession(Session):
    def call(self,operation,**parameters):
        if parameters.get('command_id')=='target.data_block.element.set':set_phase('composition')
        return super().call(operation,**parameters)


@pytest.mark.parametrize('code,storage',[(0,0),(64,0),(0,64)],ids=['base','code64','storage64'])
def test_normal_composition_fixed_outputs_with_unrelated_work(tmp_path,record_property,code,storage):
    with subsystem(tmp_path,code,storage) as f,real_server() as origin:
        c=ObservedSession(origin,f);set_phase('admission');c.call('state',migrate_current_definitions=True)
        set_phase('setup')
        with measured(allocation_counts=True) as work:
            try:evidence=owner_jobs(c,conflicting=False)
            except Exception as error:
                record_property('normal_semantic_composition_failure',{'unrelated_code':code,'unrelated_storage':storage,
                    'error':str(error),'evidence':getattr(error,'evidence',None),'actual_work':work})
                raise
        assert evidence['discarded_work']==evidence['retried_work']==0
        assert evidence['native_invocations_before_release']==2 and evidence['foreground_before_release']
        composed=evidence['composition']
        assert composed['native_reruns']==0 and composed['label_contributions']==1
        assert composed['concurrent_label_contributions']==1 and composed['consumers']==3
        assert composed['input_subject_instructions']==3*(9+2*code)
        if not code and not storage:
            proof=c.call('verify',expected_revision=c.ready()['revision'])
            assert proof['exact'] and proof['framework_exact']
            evidence['frozen_native_vasm_exact']=True
        record_property('normal_semantic_composition',{'unrelated_code':code,'unrelated_storage':storage,
            'evidence':evidence,'actual_work':work,'bounded_native_work':False,
            'scope':'Fixed owned output cone; broad input/proof and metadata work stays visible.'})


@pytest.mark.parametrize('rival',['binding','type','namespace'])
def test_normal_shared_dependency_at_another_site_is_not_independent(tmp_path,monkeypatch,rival,record_property):
    with subsystem(tmp_path) as f,real_server() as origin:
        first=Session(origin,f);second=Session(origin,f);first.call('state',migrate_current_definitions=True)
        prepare_owner_jobs(first)
        entered,release=threading.Event(),threading.Event();native=dc.reconcile_artifact
        def gate(*a,**kw):
            result=native(*a,**kw)
            if not entered.is_set():entered.set();assert release.wait(20)
            return result
        monkeypatch.setattr(dc,'reconcile_artifact',gate)
        pending=mutate(first,'target.data_block.element.set',{'layout_id':'pairs','offset':0,'width':8,'kind':'array',
            'array_count':2,'array_stride':4,'binding_kind':'custom_struct','type_id':'Pair'},wait_ready=False)
        try:
            assert entered.wait(10)
            if rival=='type':
                accepted=mutate(second,'target.custom_struct_field.rename',{'struct_name':'Pair','offset':2,'name':'shared_change'})
            elif rival=='binding':
                mutate(second,'target.data_block.element.set',{'layout_id':'tail','offset':0,'width':4,'kind':'array',
                    'array_count':1,'array_stride':4,'binding_kind':'custom_struct','type_id':'Pair'})
                mutate(second,'comment.edit',{'text':'Post-native independent observation.'},offset=12)
            else:
                # The other physical site's spelling cannot steal the pending
                # owner's existing canonical name. Early refusal is meaningful.
                with pytest.raises(OperationRefusal,match='collision|name|owner|conflict'):
                    mutate(second,'label.rename',{'name':'record_pairs'},offset=38,row_kind='label')
        finally:release.set()
        if rival=='type':
            with pytest.raises(OperationRefusal,match='conflict|upstream') as refused:first.complete(pending)
            assert refused.value.payload['outcome']=='conflict'
            assert first.ready()['revision']==accepted['revision'] and 'Pair_second(a0)' not in source(first)
        else:
            done=first.complete(pending);assert done['job']['discarded_work']==done['job']['retried_work']==0
            assert 'Pair_second(a0)' in source(first)
            if rival=='binding':
                assert 'Pair_second(a1)' in source(first) and 'Post-native independent observation.' in source(first)
        monkeypatch.setattr(dc,'reconcile_artifact',native)
        clean_reopen_agreement(first,control_occurrences=True)
        record_property('shared_dependency_control',{'rival':rival,'normal_clients':2,
            'shared_type_conflict':rival=='type','shared_name_refused':rival=='namespace','clean_reopen':True})


@pytest.mark.parametrize('code,storage',[(0,0),(64,0),(0,64)],ids=['base','code64','storage64'])
def test_normal_binding_uses_affected_program_end_to_end(tmp_path,record_property,code,storage):
    """Correctness first; the unchanged whole-owner route must stay work-red.

    Setup/admission and full clean/fresh/inverse checks are outside the measured
    edit/current-views/diff operation. This is the existing binding, not a
    preselected output projection or another application entry point.
    """
    import time
    from collections import Counter
    from unittest.mock import patch
    from amiga_reversing.tools import definition_components as cc,source_symbol_program as symbols
    from tests.restore_workflow.cases import undo
    from tests.restore_workflow.working_session import _document,oracle,assert_diff
    with subsystem(tmp_path,code,storage) as f,real_server() as origin:
        c=Session(origin,f);c.call('state',migrate_current_definitions=True)
        prepare_owner_jobs(c)
        before=_document(f,False);base=c.ready()['revision'];old_text=source(c)
        if not code and not storage:
            from amiga_reversing.tools import definition_routine_inputs as routines
            # Same accepted instructions/metadata, not a fabricated empty call
            # effect. The existing selected producer explicitly needs an import.
            units=[u for u in before['source_selections'] if u['kind']=='instruction']
            with pytest.raises(ValueError,match='call requires admitted input/effect boundary') as boundary:
                routines._native_boundary(f['original'].read_bytes(),units,before['policy'],[],
                    dc.cb._platform_file_dll(ROOT),4096)
            record_property('selected_native_import_blocker',str(boundary.value))
        calls=Counter();document=cc.CurrentDefinitions.document;resolved=symbols.resolved
        borrow=cc.CurrentDefinitions._borrow_value;rows=cc.CurrentDefinitions._iter_rows;chunk=cc.CurrentDefinitions._chunk
        whole={'source_selections','source_globals/expressions','source_globals/declarations','source_globals/labels',
               'source_globals/runtime_aliases','definitions/facts','definitions/spans','definitions/labels',
               'definitions/label_requests','policy/data_block_layouts','policy/seeded_entities'}
        def materialize(*a,**kw):calls['whole_owner_document']+=1;return document(*a,**kw)
        def resolve(*a,**kw):calls['whole_owner_symbols']+=1;return resolved(*a,**kw)
        def borrowed(current,name):
            if name in whole:calls['whole_family:'+name]+=1
            return borrow(current,name)
        def iterated(current,name):
            if name in whole:calls['whole_iteration:'+name]+=1
            yield from rows(current,name)
        def selected_chunk(current,name,descriptor):
            # The fixture's original subsystem ends after its receiver cell.
            # Unrelated payloads cannot become free merely by reading each one
            # separately. Authenticated index ancestors remain fully counted.
            if name in whole|{'accepted_source_program','accepted_source_dependencies'} and descriptor.get('start',0)>=f['offsets']['receiver']+4:
                calls['unrelated_payload:'+name]+=1
            return chunk(current,name,descriptor)
        with measured(allocation_counts=True) as work,patch.object(cc.CurrentDefinitions,'document',materialize),patch.object(symbols,'resolved',resolve),patch.object(cc.CurrentDefinitions,'_borrow_value',borrowed),patch.object(cc.CurrentDefinitions,'_iter_rows',iterated),patch.object(cc.CurrentDefinitions,'_chunk',selected_chunk):
            set_phase('affected_save');started=time.perf_counter()
            changed=mutate(c,'target.data_block.element.set',{'layout_id':'pairs','offset':0,'width':8,'kind':'array',
                'array_count':2,'array_stride':4,'binding_kind':'custom_struct','type_id':'Pair'})
            durable=time.perf_counter()-started;set_phase('affected_current')
            viewed=c.call('inspect',source_offset=24,expected_revision=changed['revision'])
            assert 'Pair_second(a0)' in viewed['instructions']['items'][0]['text']
            refs=c.call('query',kind='references',source_offset=24,direction='outgoing',expected_revision=changed['revision'])
            assert 'Pair_second' in str(refs['items'])
            usable=time.perf_counter()-started;set_phase('affected_diff')
            diff=c.call('query',kind='source_diff',base_revision=base,revision=changed['revision'])
            complete=time.perf_counter()-started
        set_phase('outside_timed_oracle')
        after=_document(f,False)
        expected=oracle(before,after)
        # The reused operand oracle's routine arithmetic belongs to its own
        # different assembly fixture. This case uses complete, independently
        # scanned accepted boundary records, with unknown attribution explicit.
        offsets={(r['section_index'],r['source_offset']) for r in expected['operands']}
        units=lambda d:{(u['section_index'],u['source_offset']):u for u in d['source_selections']}
        a,b=units(before),units(after)
        offsets.update(k for k in a.keys()|b.keys() if a.get(k)!=b.get(k))
        affected=set();unassigned=[]
        for section,offset in sorted(offsets):
            starts={r['start'] for d in (before,after) for r in d.get('source_routine_boundaries',{}).values()
                    if section==0 and r.get('closed') is True and r['start']<=offset<r['end']}
            if len(starts)==1:affected.update(starts)
            else:unassigned.append({'section_index':section,'source_offset':offset,'reason':'no unique admitted routine boundary'})
        expected['affected_routines']=sorted(affected)
        assert_diff(diff,expected,base,changed['revision'])
        assert diff['unassigned']==unassigned
        assert expected['operands']
        omitted={**expected,'operands':expected['operands'][1:]}
        with pytest.raises(AssertionError,match='operands differs'):
            assert_diff(diff,omitted,base,changed['revision'])
        clean_reopen_agreement(c,control_occurrences=True)
        undo(c,changed['action'])
        assert source(c)==old_text
        clean_reopen_agreement(c,control_occurrences=True)
        profile=changed['job']['reconciliation']
        record_property('affected_program_contract',{'unrelated_code':code,'unrelated_storage':storage,
            'calls':dict(calls),'actual_work':work,'reconciliation':profile,
            'durable_seconds':durable,'usable_seconds':usable,'including_diff_seconds':complete,
            'clean_source':True,'fresh_reopen':True,'exact_inverse':True})
        assert not calls['whole_owner_document'],'normal binding still hydrates whole owner in preparation/publication/readback'
        assert not calls['whole_owner_symbols'],'normal binding still resolves whole owner symbols'
        assert not any(v for k,v in calls.items() if k.startswith(('whole_family:','whole_iteration:','unrelated_payload:'))), 'ordinary transaction/readback still consumes unrelated family or payload'
        assert profile['ordinary_work']['whole_owner_document_materialized'] is False
        nodes=profile.get('selected_nodes',profile.get('subject_accepted_instructions'))
        assert type(nodes) is int and 3<=nodes<=9,'actual affected native work missing or unrelated instructions entered ordinary solve'
