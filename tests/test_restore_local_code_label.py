"""One names-only code-label contract over native accepted symbol records."""
import json
import os
import time
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import patch

import pytest

from amiga_reversing.disasm import restoration_current as normal
from amiga_reversing.tools import definition_checkpoint as dc,definition_components as cc,source_symbol_program as symbols
from tests.test_restore_control_writer_work import workload
from tests.restore_workflow.fixture import ROOT,project_fixture,real_server
from tests.restore_workflow.cases import mutate,undo,source,clean_reopen_agreement
from tests.restore_workflow.run import Session
from tests.restore_workflow.scope import measured,set_phase


@contextmanager
def admitted_code_owner(folder,labels=0,routines=0,*,canonical=True):
    text,metadata,tail=workload(labels,routines)
    # Explicit word-format assertions close the source grammar, not code
    # reachability. The separate legacy seed case owns actual raw admission.
    metadata['seeded_entities']=[{'type':'data','hunk':0,'addr':tail,'end':150 if routines else 408,
        'unit':'word','subtype':'raw','seed_origin':'manual_analysis','review_status':'seeded',
        'citation':'Explicit public word-format source owner.'}]
    if routines:metadata['seeded_entities'].append({**metadata['seeded_entities'][0],'addr':406,'end':408})
    path=folder/'source.s';path.write_text(text)
    with project_fixture(source_path=path,metadata_fields=metadata) as f,real_server() as origin:
        c=Session(origin,f);c.call('state',migrate_current_definitions=True,source_routing='source-routes-v2')
        mutate(c,'target.code_label.add',{'hunk':0,'addr':6,'name':'named_helper'})
        current=normal.open_current(f['root'],project_root=ROOT);before=source(c);started=time.perf_counter();capture={}
        # Existing explicit native admission and existing primary importer.
        # Not a new service, command or implicit/default upgrade.
        if canonical:
            doc=symbols.capture(current.document(),profile=capture)
            current=cc.import_current(current.store,doc,current.original,expected_parent=current.revision)
        admission=time.perf_counter()-started
        assert source(c)==before
        yield c,f,current,{'capture':capture,'seconds':admission}


@pytest.fixture(scope='module')
def local_code_matrix():return {}


@pytest.mark.parametrize('labels,routines',[(0,0),(64,0),(0,64)],ids=['base','labels','routines'])
def test_local_code_rename_avoids_whole_owner_analysis(tmp_path,labels,routines,record_property,local_code_matrix):
    with admitted_code_owner(tmp_path,labels,routines) as (c,f,current,admission):
        base=current.revision;before=source(c);set_phase('local_code_rename')
        def forbidden(*args,**kwargs):raise AssertionError('local code rename rebuilt whole analysis/source')
        with measured(read_sets=True,allocation_counts=True) as work,patch.object(dc,'reconcile_artifact',forbidden),patch.object(cc.CurrentDefinitions,'document',forbidden):
            changed=mutate(c,'label.rename',{'name':'renamed_helper'},offset=6,row_kind='label')
        assert 'renamed_helper' in c.call('inspect',source_offset=0)['instructions']['items'][0]['text']
        profile=changed['job']['reconciliation'];assert profile['ordinary_work']['accepted_cfg_input_instructions']==0
        clean_reopen_agreement(c)
        undo(c,changed['action']);assert c.ready()['revision']==base and source(c)==before
        job=next(v for k,v in work.items() if k.endswith(':semantic_job'))
        assert job['native_allocation_counting_qualified']==1
        evidence={'labels':labels,'routines':routines,'admission':admission,'work':work,'profile':profile,
                  'clean_oracle':True,'exact_inverse':True,'normal_caller_operand':True}
        local_code_matrix[(labels,routines)]=evidence
        if dest:=os.environ.get('RESTORE_LOCAL_CODE_RECEIPTS'):
            p=Path(dest);p.mkdir(parents=True,exist_ok=True)
            (p/f'{labels}-{routines}.json').write_text(json.dumps(evidence,indent=2,sort_keys=True)+'\n')
        record_property('local_code',{'labels':labels,'routines':routines,'ordinary':profile['ordinary_work']})


def test_local_code_fixed_native_work(local_code_matrix):
    assert set(local_code_matrix)=={(0,0),(64,0),(0,64)}
    jobs=[next(v for k,v in s['work'].items() if k.endswith(':semantic_job')) for s in local_code_matrix.values()]
    for metric in ('native_allocation_calls','native_allocation_requested_bytes'):
        assert {job[metric] for job in jobs}=={0},metric


@pytest.mark.parametrize('collision',[False,True],ids=['disjoint_comment','namespace_conflict'])
def test_local_code_namespace_and_disjoint_publication(tmp_path,collision,monkeypatch):
    import threading
    from tests.restore_workflow.cases import OperationRefusal
    with admitted_code_owner(tmp_path) as (c,f,current,admission):
        # The Carrier root itself is deliberately ineligible (entry ownership).
        # Add a second bare code declaration through native re-admission once.
        doc=current.document();doc['policy']['seeded_code_labels'].append({
            'hunk':0,'addr':16,'name':'IndependentLabel','seed_origin':'manual_analysis',
            'review_status':'seeded','citation':'Independent accepted code declaration.'})
        doc['admission_policy_sha256']=dc.sha(dc.canonical(doc['policy']))
        # Re-admission must use a fresh native source, not refresh old bindings.
        clean,artifact,_=dc.migrate(f['original'],doc['policy'],member=doc['member'],source_revision='local-code-concurrency',
            load_address=0x1000,entry_address=0x1000,capture_source_definitions=True)
        artifact.close();current=cc.import_current(current.store,symbols.capture(clean),current.original,expected_parent=current.revision)
        base=current.revision;before=source(c);entered,release=threading.Event(),threading.Event();real=symbols.selected
        def gate(*args,**kwargs):
            if kwargs.get('replacement') and threading.current_thread() is not threading.main_thread() and not entered.is_set():
                entered.set();assert release.wait(30),'code-name publication watchdog'
            return real(*args,**kwargs)
        monkeypatch.setattr(symbols,'selected',gate)
        pending=mutate(c,'label.rename',{'name':'Destination'},offset=6,row_kind='label',wait_ready=False)
        try:
            assert entered.wait(15),'normal code-name operation never reached native slot check'
            assert 'named_helper' in c.call('inspect',source_offset=0)['instructions']['items'][0]['text']
            foreground=(mutate(c,'label.rename',{'name':'Destination'},offset=16,row_kind='label') if collision else
                        mutate(c,'comment.edit',{'text':'Independent code-name note.'},offset=4))
        finally:release.set()
        if collision:
            with pytest.raises(OperationRefusal,match='conflict|changed'):c.complete(pending)
            assert c.ready()['revision']==foreground['revision']
            assert 'named_helper' in c.call('inspect',source_offset=0)['instructions']['items'][0]['text']
        else:
            changed=c.complete(pending)
            assert 'Destination' in c.call('inspect',source_offset=0)['instructions']['items'][0]['text']
            assert 'Independent code-name note.' in source(c)
            undo(c,changed['action']);assert 'Independent code-name note.' in source(c)
        clean_reopen_agreement(c)
        undo(c,foreground['action']);assert c.ready()['revision']==base and source(c)==before


def test_actual_seed_reachability_remains_a_distinct_native_path():
    from tests.restore_workflow.cases import code_data
    with project_fixture() as f,real_server() as origin:
        c=Session(origin,f);c.call('state',migrate_current_definitions=True)
        result=code_data(c)
        assert result['native_admission']['control_work']['admitted']==2
        assert result['native_retraction']['control_work']['retracted']==2
        assert result['exact_inverse']


def test_local_code_refuses_entry_claim_and_preserves_metadata_name_bounds(tmp_path):
    from tests.restore_workflow.cases import OperationRefusal
    with admitted_code_owner(tmp_path) as (c,f,current,admission):
        base=current.revision;before=source(c)
        for name,offset in (('MustNotRenameRoot',12),('N'*64,6),('Carrier',6)):
            with pytest.raises(OperationRefusal,match='competing|codec|collision'):
                mutate(c,'label.rename',{'name':name},offset=offset,row_kind='label')
            assert c.ready()['revision']==base and source(c)==before
        changed=mutate(c,'label.rename',{'name':'N'*63},offset=6,row_kind='label')
        clean_reopen_agreement(c)
        undo(c,changed['action']);assert c.ready()['revision']==base and source(c)==before


def test_local_code_alias_is_not_silently_admitted(tmp_path):
    from tests.restore_workflow.cases import OperationRefusal
    text,metadata,tail=workload(0,0)
    metadata['seeded_entities']=[{'type':'data','hunk':0,'addr':tail,'end':408,'unit':'word','subtype':'raw',
        'seed_origin':'manual_analysis','review_status':'seeded','citation':'Explicit word-format source.'}]
    metadata['absolute_code_labels']=[{'addr':0x1006,'name':'RuntimeAlias','seed_origin':'manual_analysis',
        'review_status':'seeded','citation':'Actual mapped runtime namespace negative.'}]
    path=tmp_path/'alias.s';path.write_text(text)
    with project_fixture(source_path=path,metadata_fields=metadata) as f,real_server() as origin:
        c=Session(origin,f);c.call('state',migrate_current_definitions=True)
        mutate(c,'target.code_label.add',{'hunk':0,'addr':6,'name':'named_helper'})
        current=normal.open_current(f['root'],project_root=ROOT);base=current.revision;before=source(c)
        try:canonical=symbols.capture(current.document())
        except ValueError as error:
            assert 'unsupported' in str(error) or 'unrecognized' in str(error)
            assert c.ready()['revision']==base and source(c)==before
            return  # Explicit native producer refusal, never a local-save pass.
        current=cc.import_current(current.store,canonical,current.original,expected_parent=base);base=current.revision
        with pytest.raises(OperationRefusal,match='alias|runtime|wider'):
            mutate(c,'label.rename',{'name':'MustNotRenameAlias'},offset=6,row_kind='label')
        assert c.ready()['revision']==base and source(c)==before
