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
