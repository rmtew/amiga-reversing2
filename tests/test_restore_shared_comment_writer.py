"""Normal comment writes must use the shared atomic owner publisher."""
import concurrent.futures
import json
import threading
import time
from unittest.mock import patch

import pytest

from tests.restore_workflow.cases import OperationRefusal
from amiga_reversing.tools import definition_components as cc
from tests.restore_workflow.fixture import real_server,fresh_server
from tests.restore_workflow.persistent_session import fixture_case
from tests.restore_workflow.run import Session
from tests.restore_workflow.scope import measured,set_phase


def request(c,route,offset,text):
    row=c.call('inspect',source_offset=offset,**route)
    return {'expected_revision':row['revision'],'command_id':'comment.edit',
        'context':row['commands']['context'],'parameters':{'text':text},
        'evidence':{'reason':'Exact public annotation owner.','evidence_refs':[row['locator']['row_key']]},**route}


def edit(c,route,offset,text):return c.call('interpret',**request(c,route,offset,text))


@pytest.mark.parametrize('disk',[False,True])
def test_normal_comment_lifecycle_selective_inverse_and_reopen_share_writer(tmp_path,disk):
    with fixture_case(tmp_path,disk) as (f,route),real_server() as origin:
        c=Session(origin,f);base=c.call('state',migrate_current_definitions=True,**route)['revision']
        original=c.call('export',binary_assets=True)['package'];calls=[];real=cc.ScopedComponentUpdate.commit
        def commit(prepared):calls.append(prepared);return real(prepared)
        with patch.object(cc.ScopedComponentUpdate,'commit',commit):
            first=edit(c,route,6,'First durable comment.')
            changed=edit(c,route,6,'Replacement durable comment.')
            c.call('rollback',expected_revision=changed['revision'],action_id=changed['action']['action_id'],**route)
            removed=c.call('rollback',expected_revision=first['revision'],action_id=first['action']['action_id'],**route)
        assert removed['revision']==base and c.call('export',binary_assets=True)['package']==original
        assert len(calls)==4,'normal add/replace/remove bypass the shared atomic publisher'
        a=edit(c,route,6,'Selective first.');b=edit(c,route,12,'Independent second.')
        c.call('rollback',expected_revision=b['revision'],action_id=a['action']['action_id'],**route)
        assert 'Selective first.' not in str(c.call('inspect',source_offset=6,**route))
        assert 'Independent second.' in str(c.call('inspect',source_offset=12,**route))
        if disk:
            assert 'Independent second.' not in str(c.call('inspect',source_offset=0,member_id='overlay',media_paths=route['media_paths']))
        with fresh_server() as (fresh,_):
            reopened=Session(fresh,f)
            assert 'Independent second.' in str(reopened.call('inspect',source_offset=12,**route))
            head=reopened.call('state',**route)['revision']
            final=reopened.call('rollback',expected_revision=head,action_id=b['action']['action_id'],**route)
            assert reopened.call('export',binary_assets=True)['package']==original, 'selective inverse changed source instead of only physical identity'
            assert final['revision']==base, 'selective inverse failed to restore the original immutable revision'
        with pytest.raises(OperationRefusal):c.call('interpret',**{**request(c,route,6,'stale'),'expected_revision':first['revision']})


@pytest.mark.parametrize('disk',[False,True])
@pytest.mark.parametrize('overlap',[False,True])
def test_prepared_comment_composes_or_explicitly_conflicts_without_loss(tmp_path,disk,overlap):
    with fixture_case(tmp_path,disk) as (f,route),real_server() as origin:
        c=Session(origin,f);c.call('state',migrate_current_definitions=True,**route)
        body=request(c,route,6,'Held first.')
        entered,release=threading.Event(),threading.Event();real=cc.ScopedComponentUpdate.commit
        def held(prepared):
            if threading.current_thread().name not in names:
                names.add(threading.current_thread().name)
                if len(names)==1:
                    entered.set();assert release.wait(10),'comment gate watchdog'
            return real(prepared)
        names=set()
        with patch.object(cc.ScopedComponentUpdate,'commit',held),concurrent.futures.ThreadPoolExecutor() as pool:
            pending=pool.submit(c.call,'interpret',**body)
            try:
                assert entered.wait(2),'comment never entered shared prepared commit'
                other=edit(c,route,6 if overlap else 12,'Foreground survives.')
                assert not release.is_set()
            finally:release.set()
            if overlap:
                with pytest.raises(OperationRefusal,match='conflict|stale'):pending.result(timeout=15)
            else:
                saved=pending.result(timeout=15)
                assert saved['commit_profile']['reconciled_components']==1
        with fresh_server() as (fresh,_):
            r=Session(fresh,f)
            assert 'Foreground survives.' in str(r.call('inspect',source_offset=6 if overlap else 12,**route))
            assert ('Held first.' in str(r.call('inspect',source_offset=6,**route))) is (not overlap)


@pytest.mark.parametrize('disk,owners,code',[(False,0,0),(False,0,64),(True,0,0),(True,8,0),(True,32,0)])
def test_normal_comment_authenticates_touched_objects_not_all_source(tmp_path,disk,owners,code):
    with fixture_case(tmp_path,disk,extra_owners=owners,extra_code=code) as (f,route),real_server() as origin:
        c=Session(origin,f);c.call('state',migrate_current_definitions=True,**route)
        edit(c,route,6,'Existing annotation.')
        body=request(c,route,6,'Scoped replacement.')
        with measured() as work:
            set_phase('replace');began=time.perf_counter();saved=c.call('interpret',**body);seconds=time.perf_counter()-began
        row=work['replace:interpret'];profile=saved['commit_profile']
        print(json.dumps({'disk':disk,'owners':owners,'code':code,'seconds':seconds,'profile':profile,
            'work':{k:v for k,v in row.items() if k not in ('object_hashes',)}},sort_keys=True))
        assert profile.get('authenticated_consumed_objects') is not None,'shared scoped-object authentication unavailable'
        assert profile['authenticated_consumed_objects']<=4
        assert profile['authenticated_written_objects']<=2
        assert row.get('canonical_owner_opens',0)<=1
        assert row['native_tool_auth_read_bytes']>0,'save skipped mutable native authentication'
        assert row['owner_manifest_serialized_bytes_under_lock']>0,'owner-root work not measured'
        assert row['comment_code_auth_bytes_under_lock']>0,'extracted implementation lost its final freshness check'
        if disk:assert row.get('image_read_bytes',0)>0
        assert not profile.get('whole_document_materialized',False)



@pytest.mark.parametrize('disk',[False,True])
def test_composed_comment_inverse_preserves_existing_authored_order(tmp_path,disk):
    rows=[{'hunk':0,'addr':12,'comment':'Existing late owner.'},
          {'hunk':0,'addr':0,'comment':'Existing early owner.'}]
    with fixture_case(tmp_path,disk,entry_comments=rows) as (f,route),real_server() as origin:
        c=Session(origin,f);base=c.call('state',migrate_current_definitions=True,**route)['revision']
        initial=c.call('export',binary_assets=True)['package']
        body=request(c,route,6,'Added beside existing owners.')
        entered,release=threading.Event(),threading.Event();real=cc.ScopedComponentUpdate.commit
        def held(prepared):
            if not entered.is_set():
                entered.set();assert release.wait(10)
            return real(prepared)
        with patch.object(cc.ScopedComponentUpdate,'commit',held),concurrent.futures.ThreadPoolExecutor() as pool:
            pending=pool.submit(c.call,'interpret',**body)
            try:
                assert entered.wait(5)
                other=edit(c,route,12,'Changed existing owner.')
            finally:release.set()
            saved=pending.result(timeout=15)
        reset=c.call('rollback',expected_revision=saved['revision'],action_id=saved['action']['action_id'],**route)
        assert reset['revision']==other['revision'],'composition reordered untouched authored comments'
        final=c.call('rollback',expected_revision=reset['revision'],action_id=other['action']['action_id'],**route)
        assert final['revision']==base and c.call('export',binary_assets=True)['package']==initial


@pytest.mark.parametrize('disk,offset,wide',[(False,0,False),(False,6,False),(True,0,False),
    (True,6,False),(False,0,True),(True,6,True)])
def test_mixed_save_keeps_comment_order_provenance_and_exact_inverse(tmp_path,disk,offset,wide):
    from tests.restore_workflow.working_session import _document
    from tests.restore_workflow.persistent_session import field_batch
    comments=[{'hunk':0,'addr':12,'comment':'Existing late owner.'},
              {'hunk':0,'addr':0,'comment':'Existing early owner.'}]
    with fixture_case(tmp_path,disk,entry_comments=comments) as (f,route),real_server() as origin:
        c=Session(origin,f);base=c.call('state',migrate_current_definitions=True,**route)['revision']
        prior=_document(f,disk)['policy']['entry_comments']
        helper=c.call('inspect',source_offset=6,**route)
        note=request(c,route,offset,'Mixed durable owner.')
        entries=field_batch(helper,'mixed')+[{'command_id':'comment.edit','context':note['context'],
            'parameters':note['parameters'],'evidence':note['evidence']}]
        if wide:
            # A real unsupported narrow family, not a mocked solver branch.
            entries[0]={'command_id':'target.custom_struct.add','context':helper.get('target_context',{'kind':'target'}),
                'parameters':{'name':'MixedRecord','size':2,'fields':[{'name':'value','type':'WORD','offset':0,'size':2}]},
                'evidence':entries[0]['evidence']}
        prepared=[];real_prepare=cc.CurrentDefinitions.prepare_update
        def observed_prepare(current,*args,**kwargs):
            result=real_prepare(current,*args,**kwargs);prepared.append(result);return result
        with patch.object(cc.CurrentDefinitions,'prepare_update',observed_prepare):
            saved=c.complete(c.call('interpret_batch',expected_revision=base,entries=entries,**route))
        if wide:assert len(prepared)==1 and isinstance(prepared[0],cc.ScopedComponentUpdate)
        expected=[{**r,**({'comment':'Mixed durable owner.'} if r['addr']==offset else {})} for r in prior]
        if offset==6:expected.append({'hunk':0,'addr':offset,'comment':'Mixed durable owner.'})
        assert _document(f,disk)['policy']['entry_comments']==expected
        with fresh_server() as (fresh,_):
            r=Session(fresh,f)
            assert 'Mixed durable owner.' in str(r.call('inspect',source_offset=offset,**route))
            reset=r.call('rollback',expected_revision=saved['revision'],action_id=saved['actions'][0]['action_id'],**route)
            assert reset['revision']==base and _document(f,disk)['policy']['entry_comments']==prior


@pytest.mark.parametrize('disk',[False,True])
def test_invalid_mixed_comment_refuses_before_real_wider_preparation(tmp_path,disk):
    from amiga_reversing.tools import definition_checkpoint as dc
    with fixture_case(tmp_path,disk) as (f,route),real_server() as origin:
        c=Session(origin,f);base=c.call('state',migrate_current_definitions=True,**route)['revision']
        row=c.call('inspect',source_offset=6,**route);calls=[];real=dc.reconcile_artifact
        def observed(*args,**kwargs):calls.append(True);return real(*args,**kwargs)
        entries=[{'command_id':'target.custom_struct.add','context':row.get('target_context',{'kind':'target'}),
            'parameters':{'name':'WideRecord','size':2,'fields':[{'name':'value','type':'WORD','offset':0,'size':2}]},
            'evidence':{'reason':'Actual wider-family preflight control.','evidence_refs':[row['locator']['row_key']]}},
            {'command_id':'comment.edit','context':row['commands']['context'],'parameters':{'text':'x'*192},
             'evidence':{'reason':'Must refuse the native codec limit.','evidence_refs':[row['locator']['row_key']]}}]
        refused=False
        with patch.object(dc,'reconcile_artifact',observed):
            try:c.complete(c.call('interpret_batch',expected_revision=base,entries=entries,**route))
            except OperationRefusal as error:
                assert 'comment' in str(error) and ('capacity' in str(error) or 'losslessly' in str(error))
                refused=True
        current=c.call('state',**route)['revision']
        assert refused and current==base and not calls, {'refused':refused,'head_unchanged':current==base,'wider_native_calls':len(calls)}


@pytest.mark.parametrize('disk',[False,True])
def test_replacement_publication_does_not_reencode_unrelated_owner_metadata(tmp_path,disk):
    samples=[]
    for code in (0,64):
        folder=tmp_path/str(code);folder.mkdir()
        with fixture_case(folder,disk,extra_code=code) as (f,route),real_server() as origin:
            c=Session(origin,f);c.call('state',migrate_current_definitions=True,**route)
            edit(c,route,6,'Prior immutable annotation.')
            base=c.call('state',**route)['revision'];package=c.call('export',binary_assets=True)['package']
            body=request(c,route,6,'Fixed touched replacement.')
            with measured() as work:
                set_phase('root_replace');began=time.perf_counter();saved=c.call('interpret',**body);elapsed=time.perf_counter()-began
            row=work['root_replace:interpret']
            samples.append({'code':code,'disk':disk,'seconds':elapsed,'work':{k:v for k,v in row.items() if k!='object_hashes'}})
            with fresh_server() as (fresh,_):
                r=Session(fresh,f)
                assert 'Fixed touched replacement.' in str(r.call('inspect',source_offset=6,**route))
                reset=r.call('rollback',expected_revision=saved['revision'],action_id=saved['action']['action_id'],**route)
                assert reset['revision']==base
                assert r.call('export',binary_assets=True)['package']==package
    print(json.dumps({'manifest_publication_samples':samples},sort_keys=True))
    assert all(s['work'].get('phase_entries',0)>0 for s in samples),'instrumentation absent'
    # Metadata publication must remain fixed-touch; native/media authentication
    # is a separate unchanged authority gate, not subtracted from this work.
    small,large=(s['work'] for s in samples)
    assert large['owner_manifest_serialized_bytes_under_lock']<=small['owner_manifest_serialized_bytes_under_lock']+4096
    assert large['definition_object_hash_bytes_under_lock']<=small['definition_object_hash_bytes_under_lock']+8192
    # Include metadata/index authentication: moving an inline descriptor to a
    # large referenced leaf must not hide the same work under another label.
    assert large['object_hash_bytes_under_lock']<=small['object_hash_bytes_under_lock']+8192
    assert large['owner_metadata_serialized_bytes']>0
    assert large['index_serialized_bytes']>0
    # Zero locked serialization is valid after durable off-lock staging.
    # Require observed total work and keep both total and locked bounds.
    publication=lambda row,suffix:sum(row.get(k+suffix,0) for k in ('owner_manifest_serialized_bytes','owner_metadata_serialized_bytes','index_serialized_bytes'))
    assert publication(large,'_under_lock')<=publication(small,'_under_lock')+4096
    assert publication(large,'')<=publication(small,'')+4096
