"""One normal owner must support analysis and source naming without re-admission.

This is a replacement contract, not a second application or an xfail. The
canonical arm stays red until its ordinary readers and semantic writer compose.
The existing raw fixture, native admission, Session and clean oracle are reused.
"""
import hashlib
import json
import os
import time
from pathlib import Path
from unittest.mock import patch

import pytest

from amiga_reversing.disasm import restoration_current as normal
from amiga_reversing.tools import definition_components as cc, source_symbol_program as symbols
from tests.restore_workflow.cases import OperationRefusal, clean_reopen_agreement, mutate, source, undo
from tests.restore_workflow.fixture import ROOT, fresh_server
from tests.restore_workflow.run import Session
from tests.test_restore_local_code_label import admitted_code_owner
from tests.test_definition_call_inputs import call_routine


@pytest.mark.parametrize('order',[('field','rename'),('rename','field')],ids=['field-rename','rename-field'])
@pytest.mark.parametrize('canonical',[False,True],ids=['source-routes-v2','canonical-symbols'])
def test_one_admitted_owner_supports_the_ordinary_source_session(tmp_path,canonical,order,record_property):
    failures=[];results={};accepted=[]
    with admitted_code_owner(tmp_path,canonical=canonical) as (c,f,current,admission):
        base=current.revision;before=source(c)
        family_roots={name:current.manifest['groups'].dependency_identity(name)
                      for name in current.manifest['groups'] if name.startswith(('source_type_inputs/','source_routine_boundaries/'))}
        assert 'named_helper' in c.call('inspect',source_offset=0)['instructions']['items'][0]['text']
        assert 'Pair_second' in c.call('inspect',source_offset=6)['instructions']['items'][0]['text']
        results['source_routing_profile']=current.manifest.get('source_routing','legacy-literal')
        assert results['source_routing_profile']=='source-routes-v2'
        assert len(family_roots)==4
        def no_admission(*args,**kwargs):raise AssertionError('ordinary session attempted a second admission')
        with patch.object(symbols,'capture',no_admission),patch.object(cc,'import_current',no_admission):
            try:
                refs=c.call('query',kind='references',source_offset=0,direction='outgoing')
                assert any(r.get('target_offset')==6 and r['symbol']=='named_helper' for r in refs['items'])
                results['references']=True
            except OperationRefusal as error:
                failures.append('ordinary references: '+str(error));results['references']=False
            for operation in order:
                prior=c.ready()['revision'];began=time.perf_counter()
                try:
                    if operation=='field':
                        change=mutate(c,'target.custom_struct_field.rename',{'struct_name':'Pair','offset':2,'name':'value'})
                        accepted.append(change['action'])
                        text=c.call('inspect',source_offset=6)['instructions']['items'][0]['text']
                        assert 'Pair_value' in text and 'Pair_second' not in text
                        results['scalar_dependent_operand']=True
                        results['scalar_reconciliation']=change['job']['reconciliation']
                        if canonical:
                            assert results['scalar_reconciliation']['ordinary_work']['whole_owner_document_materialized'] is False
                            assert results['scalar_reconciliation']['ordinary_work']['accepted_cfg_input_instructions']==2
                            assert results['scalar_reconciliation']['preserved_proof_records'] is True
                    else:
                        change=mutate(c,'label.rename',{'name':'renamed_helper'},offset=6,row_kind='label')
                        accepted.append(change['action'])
                        assert 'renamed_helper' in c.call('inspect',source_offset=0)['instructions']['items'][0]['text']
                        results['code_rename']=True
                    results[operation+'_request_to_readback_seconds']=time.perf_counter()-began
                    live=normal.open_current(f['root'],project_root=ROOT)
                    assert live.manifest.get('source_routing')=='source-routes-v2'
                    if canonical:assert symbols.GROUP in live.manifest['groups']
                    assert c.ready()['authority']=='current_definitions_review_v1'
                except OperationRefusal as error:
                    assert c.ready()['revision']==prior,'refused edit partially published'
                    failures.append('ordinary '+operation+' save: '+str(error));results[operation]=False
            if not failures:
                links=c.call('query',kind='references',source_offset=0,direction='outgoing')
                assert any(r.get('target_offset')==6 and r['symbol']=='renamed_helper' for r in links['items'])
                typed=c.call('query',kind='references',source_offset=6,direction='outgoing')
                assert any(r['source_offset']==6 and r['symbol']=='Pair_value' and r['target_offset'] is None for r in typed['items'])
                results['affected_reference_anchors']=True
            changed_source=source(c)
        if canonical and order==('field','rename') and os.environ.get('RESTORE_UNIFIED_FINAL_VERIFY')=='1':
            from tests.restore_workflow.cases import independent_rebuild
            results['independent_frozen_bytes']=independent_rebuild(c,review=False)
        # Full semantic reference and fresh process are outside ordinary work.
        clean_reopen_agreement(c)
        with fresh_server() as (origin,_):
            fresh=Session(origin,f)
            with patch.object(symbols,'capture',no_admission),patch.object(cc,'import_current',no_admission):
                assert source(fresh)==changed_source
                assert fresh.ready()['revision']==c.ready()['revision']
        with patch.object(symbols,'capture',no_admission),patch.object(cc,'import_current',no_admission):
            for action in reversed(accepted):undo(c,action)
            assert c.ready()['revision']==base and source(c)==before
        reopened=normal.open_current(f['root'],project_root=ROOT)
        assert {name:reopened.manifest['groups'].dependency_identity(name) for name in family_roots}==family_roots
        evidence={'candidate_mode':'canonical-symbols' if canonical else 'source-routes-v2',
                  'base_revision':base,'order':list(order),'admission':admission,'existing_type_or_routine_proof_count':len(family_roots),
                  'original_sha256':hashlib.sha256(f['raw']).hexdigest(),
                  'export_sha256':hashlib.sha256(changed_source.encode()).hexdigest(),'results':results,
                  'fresh_reopen_export':True,'exact_inverse':True,'no_second_admission':True,'failures':failures}
        if dest:=os.environ.get('RESTORE_UNIFIED_SOURCE_RECEIPTS'):
            p=Path(dest);p.mkdir(parents=True,exist_ok=True)
            (p/(evidence['candidate_mode']+'-'+'-'.join(order)+'.json')).write_text(json.dumps(evidence,indent=2,sort_keys=True)+'\n')
        record_property('unified_source',evidence)
        assert failures==[],failures


def test_unclassified_tail_cannot_enter_the_unified_name_model(tmp_path):
    from tests.test_restore_control_writer_work import workload
    from tests.restore_workflow.fixture import project_fixture,real_server
    text,metadata,_=workload(0,0);path=tmp_path/'unclassified.s';path.write_text(text)
    with project_fixture(source_path=path,metadata_fields=metadata) as f,real_server() as origin:
        c=Session(origin,f);c.call('state',migrate_current_definitions=True,source_routing='source-routes-v2')
        current=normal.open_current(f['root'],project_root=ROOT);before=source(c)
        with pytest.raises(ValueError,match='body producer unsupported'):
            symbols.capture(current.document())
        assert c.ready()['revision']==current.revision and source(c)==before
        assert 'source_globals/symbol_program' not in normal.open_current(f['root'],project_root=ROOT).manifest['groups']


@pytest.mark.parametrize('disk',[False,True],ids=['raw','disk'])
@pytest.mark.parametrize('damage',['proof','missing','policy'],ids=['stale-proof-widens','missing-proof-widens','changed-policy-refuses'])
def test_canonical_semantic_save_never_refreshes_stale_evidence(tmp_path,damage,disk,record_property):
    from amiga_reversing.tools import definition_type_scopes as scopes
    from tests.test_accepted_call_boundary import normal_edit
    edit=normal_edit if disk else mutate
    with admitted_code_owner(tmp_path,disk=disk) as (c,f,current,_):
        key=scopes.PREFIX+'Pair';proof=current.value(key)
        if damage=='proof':
            proof['dependencies']['source_globals/labels']='f'*64
            proof['roots'][0]['end']=len(f['raw'])+2
            changes={key:cc._group(current.store.root,['source_type_inputs','Pair'],proof)}
        elif damage=='missing':changes={}
        else:
            family='policy/seeded_code_labels';rows=current.value(family)
            rows[0]={**rows[0],'name':'UnadmittedPolicyName'}
            changes={family:cc._group(current.store.root,family.split('/'),rows)}
        with current.store._lock(exclusive=True):
            bad=cc._publish(current.store,{**current.manifest,'groups':current.manifest['groups'].changed(changes,removed=[key] if damage=='missing' else [])})
        base=c.ready()['revision'];before=None if damage=='policy' else source(c)
        if damage=='policy':
            with pytest.raises(OperationRefusal,match='policy.*changed'):
                edit(c,'target.custom_struct_field.rename',{'struct_name':'Pair','offset':2,'name':'value'})
            assert c.ready()['revision']==base
        else:
            # A deliberately false extent cannot become accepted by rebinding
            # its digest. Whole accepted-CFG solve and actual native re-capture
            # must replace it; no bounded permission is claimed.
            saved=edit(c,'target.custom_struct_field.rename',{'struct_name':'Pair','offset':2,'name':'value'})
            profile=saved['job']['reconciliation']
            assert profile['ordinary_work']['whole_owner_document_materialized'] is True
            assert profile['ordinary_work']['accepted_cfg_input_instructions']>0
            live=(__import__('tests.test_restore_region_disk',fromlist=['selected']).selected(f)[1] if disk else normal.open_current(f['root'],project_root=ROOT));fresh=live.value(key)
            assert scopes.current_dependencies(fresh,live)
            assert fresh['dependencies']==scopes.dependencies(live.manifest['groups'],record=fresh)
            assert fresh['roots'][0]['end']<len(f['raw']) and fresh['closed']
            # Recovery must restore a usable permission, not merely publish a
            # fresh-looking record. The next ordinary save is selected again.
            next_edit=edit(c,'target.custom_struct_field.rename',{'struct_name':'Pair','offset':2,'name':'next_value'})
            assert next_edit['job']['reconciliation']['ordinary_work']['whole_owner_document_materialized'] is False
            assert 'Pair_next_value' in c.call('inspect',source_offset=6)['instructions']['items'][0]['text']
            undo(c,next_edit['action']);assert c.ready()['revision']==saved['revision']
            if disk and damage=='missing' and os.environ.get('RESTORE_WIDER_FINAL_VERIFY')=='1':
                proof=c.call('verify',expected_revision=saved['revision'])
                assert proof['exact'] and proof['coverage']['complete']
                record_property('wider_frozen_proof',proof)
            if disk:__import__('tests.test_restore_region_disk',fromlist=['clean_disk']).clean_disk(c,control_occurrences=True)
            else:clean_reopen_agreement(c,control_occurrences=True)
            undo(c,saved['action']);assert c.ready()['revision']==base and source(c)==before
            restored=(__import__('tests.test_restore_region_disk',fromlist=['selected']).selected(f)[1] if disk else normal.open_current(f['root'],project_root=ROOT))
            if damage=='missing':assert key not in restored.manifest['groups']
            else:assert restored.value(key)==proof


@pytest.mark.parametrize('conflict',[False,True],ids=['disjoint-note','real-field-conflict'])
def test_canonical_projection_and_proofs_publish_as_one_revision(tmp_path,monkeypatch,conflict):
    import threading
    with admitted_code_owner(tmp_path) as (c,f,current,_):
        from amiga_reversing.tools import definition_region_storage as regions
        base=current.revision;before=source(c);entered,release=threading.Event(),threading.Event();real=regions.evaluate
        def gate(*args,**kwargs):
            result=real(*args,**kwargs)
            if threading.current_thread() is not threading.main_thread() and not entered.is_set():
                entered.set();assert release.wait(30),'canonical source publication watchdog'
            return result
        monkeypatch.setattr(regions,'evaluate',gate)
        pending=mutate(c,'target.custom_struct_field.rename',{'struct_name':'Pair','offset':2,'name':'value'},wait_ready=False)
        try:
            assert entered.wait(15),'native output did not reach canonical projection'
            assert c.ready()['revision']==base
            assert 'Pair_second' in c.call('inspect',source_offset=6)['instructions']['items'][0]['text']
            foreground=(mutate(c,'target.custom_struct_field.rename',{'struct_name':'Pair','offset':2,'name':'other_value'})
                        if conflict else mutate(c,'comment.edit',{'text':'Concurrent canonical note.'},offset=4))
            # No field/policy/source/proof subset of the background result is
            # visible while the projected immutable bundle is not published.
            assert c.ready()['revision']==foreground['revision']
            if not conflict:assert 'Pair_second' in source(c)
        finally:release.set()
        if conflict:
            with pytest.raises(OperationRefusal,match='conflict|changed|composition'):
                c.complete(pending)
            assert c.ready()['revision']==foreground['revision']
            assert 'Pair_other_value' in source(c) and 'Pair_value' not in source(c)
        else:
            changed=c.complete(pending)
            assert 'Pair_value' in source(c) and 'Concurrent canonical note.' in source(c)
            clean_reopen_agreement(c)
            undo(c,changed['action']);assert 'Concurrent canonical note.' in source(c)
        clean_reopen_agreement(c)
        undo(c,foreground['action']);assert c.ready()['revision']==base and source(c)==before


def test_canonical_consumed_proof_corruption_refuses_without_publication(tmp_path):
    from amiga_reversing.tools import definition_type_scopes as scopes
    with admitted_code_owner(tmp_path) as (c,f,current,_):
        base=current.revision;before=source(c)
        descriptor=current.manifest['groups'][scopes.PREFIX+'Pair']['object']
        path=current.store.root/'objects'/(descriptor['sha256']+'.json');original=path.read_bytes();mode=path.stat().st_mode
        path.chmod(mode|0o200)
        try:
            path.write_bytes(bytes([original[0]^1])+original[1:])  # Same-size consumed object.
            with pytest.raises(OperationRefusal,match='bytes|identity|hash|digest'):
                mutate(c,'target.custom_struct_field.rename',{'struct_name':'Pair','offset':2,'name':'value'})
            assert current.store.resolve_head()==base
        finally:
            path.write_bytes(original);path.chmod(mode)
        assert c.ready()['revision']==base and source(c)==before


def test_canonical_local_semantic_work_is_independent_of_unrelated_routines(tmp_path,record_property):
    from tests.restore_workflow.scope import measured,set_phase
    failures=[];samples=[]
    for extra in (0,64):
        folder=tmp_path/str(extra);folder.mkdir()
        with admitted_code_owner(folder,routines=extra) as (c,f,current,_):
            base=current.revision;before=source(c)
            unchanged={name:current.manifest['groups'][name] for name in current.manifest['groups']
                       if name.startswith('source_routine_boundaries/') and name!='source_routine_boundaries/00000006' or name=='source_type_inputs/Other'}
            for phase in ('before-name','after-name'):
                note=None
                if phase=='after-name':note=mutate(c,'label.rename',{'name':'renamed_helper'},offset=6,row_kind='label')
                prior=c.ready()['revision'];set_phase('canonical_selected_'+phase)
                began=time.perf_counter()
                with measured(read_sets=True,allocation_counts=True) as work:
                    saved=mutate(c,'target.custom_struct_field.rename',{'struct_name':'Pair','offset':2,'name':'value'})
                elapsed=time.perf_counter()-began
                assert 'Pair_value' in c.call('inspect',source_offset=6)['instructions']['items'][0]['text']
                usable=time.perf_counter()-began
                live=normal.open_current(f['root'],project_root=ROOT)
                stable=all(live.manifest['groups'].get(n)==v for n,v in unchanged.items())
                if not stable:failures.append(f'{extra}/{phase}: unrelated proof identity changed')
                profile=saved['job']['reconciliation'];ordinary=profile['ordinary_work']
                if ordinary['whole_owner_document_materialized']:failures.append(f'{extra}/{phase}: whole owner materialized')
                if ordinary.get('accepted_cfg_input_instructions',ordinary.get('definition_materializations'))!=2:
                    failures.append(f'{extra}/{phase}: solver/source work is not the two-instruction owner')
                jobs=[v for k,v in work.items() if k.endswith(':semantic_job')]
                assert len(jobs)==1 and jobs[0]['native_allocation_counting_qualified']==1
                samples.append({'unrelated_routines':extra,'phase':phase,'request_to_durable_seconds':elapsed,'request_to_usable_readback_seconds':usable,
                                'reconciliation':profile,'worker_work':jobs[0],'unaffected_proofs_identical':stable})
                clean_reopen_agreement(c)
                undo(c,saved['action']);assert c.ready()['revision']==prior
                if note:undo(c,note['action'])
                assert c.ready()['revision']==base and source(c)==before
    for metric in ('native_allocation_calls','native_allocation_requested_bytes'):
        for phase in ('before-name','after-name'):
            values=[s['worker_work'][metric] for s in samples if s['phase']==phase]
            if len(set(values))!=1:failures.append(phase+': '+metric+' grows with unrelated routines')
    evidence={'samples':samples,'failures':failures}
    if dest:=os.environ.get('RESTORE_CANONICAL_SELECTED_RECEIPT'):
        Path(dest).write_text(json.dumps(evidence,indent=2,sort_keys=True)+'\n')
    record_property('canonical_selected',{'failures':failures})
    assert failures==[],failures


def test_certified_canonical_field_edit_never_materializes_whole_owner(tmp_path):
    from amiga_reversing.tools import definition_checkpoint as dc
    with admitted_code_owner(tmp_path) as (c,f,current,_):
        base=current.revision;before=source(c)
        def forbidden(*args,**kwargs):raise AssertionError('certified canonical field edit used whole-owner preparation')
        with patch.object(cc.CurrentDefinitions,'document',forbidden),patch.object(dc,'reconcile_artifact',forbidden),patch.object(symbols,'project',forbidden):
            saved=mutate(c,'target.custom_struct_field.rename',{'struct_name':'Pair','offset':2,'name':'value'})
        clean_reopen_agreement(c)
        undo(c,saved['action']);assert c.ready()['revision']==base and source(c)==before


def test_selected_canonical_bundle_cannot_omit_a_native_output(tmp_path,monkeypatch):
    with admitted_code_owner(tmp_path) as (c,f,current,_):
        base=current.revision;before=source(c);real=cc.ScopedComponentUpdate.__init__;seen=[]
        def omit(self,base_,changes,expected,**kwargs):
            if kwargs.get('_source_proof') is not None:
                seen.append(1);changes=dict(changes);changes.pop('policy/custom_structs')
            return real(self,base_,changes,expected,**kwargs)
        monkeypatch.setattr(cc.ScopedComponentUpdate,'__init__',omit)
        with pytest.raises(OperationRefusal,match='selected canonical native output changed'):
            mutate(c,'target.custom_struct_field.rename',{'struct_name':'Pair','offset':2,'name':'value'})
        assert seen and c.ready()['revision']==base and source(c)==before
        monkeypatch.setattr(cc.ScopedComponentUpdate,'__init__',real)
        saved=mutate(c,'target.custom_struct_field.rename',{'struct_name':'Pair','offset':2,'name':'value'})
        clean_reopen_agreement(c);undo(c,saved['action']);assert c.ready()['revision']==base and source(c)==before


def test_canonical_changed_topology_uses_the_real_wider_solver(tmp_path,monkeypatch):
    from amiga_reversing.tools import definition_checkpoint as dc
    with admitted_code_owner(tmp_path) as (c,f,current,_):
        base=current.revision;before=source(c);real=dc.reconcile_artifact;calls=[]
        def broader(*args,**kwargs):calls.append(1);return real(*args,**kwargs)
        monkeypatch.setattr(dc,'reconcile_artifact',broader)
        saved=mutate(c,'target.custom_struct_field.add',{'struct_name':'Pair','offset':0,'name':'first','type':'WORD','size':2})
        assert calls and saved['job']['reconciliation']['ordinary_work']['whole_owner_document_materialized'] is True
        assert 'Pair_first' in source(c)
        clean_reopen_agreement(c);undo(c,saved['action']);assert c.ready()['revision']==base and source(c)==before


def test_selected_canonical_field_namespace_collision_refuses(tmp_path):
    with admitted_code_owner(tmp_path) as (c,f,current,_):
        base=current.revision;before=source(c)
        with pytest.raises(OperationRefusal,match='canonical|namespace|layout|native definition constructor refused'):
            mutate(c,'target.custom_struct_field.rename',{'struct_name':'Pair','offset':2,'name':'SIZEOF'})
        assert c.ready()['revision']==base and source(c)==before
        saved=mutate(c,'target.custom_struct_field.rename',{'struct_name':'Pair','offset':2,'name':'value'})
        clean_reopen_agreement(c);undo(c,saved['action']);assert c.ready()['revision']==base and source(c)==before


def test_old_canonical_proof_semantics_widen_without_read_time_refresh(tmp_path,monkeypatch):
    from amiga_reversing.tools import definition_type_scopes as scopes,definition_checkpoint as dc
    with admitted_code_owner(tmp_path) as (c,f,current,_):
        key=scopes.PREFIX+'Pair';record=current.value(key);record.pop('dependency_semantics')
        with current.store._lock(exclusive=True):
            old=cc._publish(current.store,{**current.manifest,'groups':current.manifest['groups'].changed({key:cc._group(current.store.root,['source_type_inputs','Pair'],record)})})
        assert c.ready()['revision']==old['revision']
        assert normal.open_current(f['root'],project_root=ROOT).value(key)==record
        calls=[];real=dc.reconcile_artifact
        def wider(*args,**kwargs):calls.append(1);return real(*args,**kwargs)
        monkeypatch.setattr(dc,'reconcile_artifact',wider)
        saved=mutate(c,'target.custom_struct_field.rename',{'struct_name':'Pair','offset':2,'name':'value'})
        assert calls and saved['job']['reconciliation']['ordinary_work']['whole_owner_document_materialized'] is True
        assert normal.open_current(f['root'],project_root=ROOT).value(key)['dependency_semantics']==scopes.CANONICAL_DEPENDENCIES
        clean_reopen_agreement(c);undo(c,saved['action']);assert c.ready()['revision']==old['revision']
        assert normal.open_current(f['root'],project_root=ROOT).value(key)==record


@pytest.mark.parametrize('extra',[0,64])
def test_warm_canonical_workspace_loop(tmp_path,extra,record_property):
    import asyncio
    from tests.restore_workflow.persistent_session import canonical_loop_case
    setup=time.perf_counter()
    with admitted_code_owner(tmp_path,routines=extra) as (c,f,current,admission):
        setup_seconds=time.perf_counter()-setup
        result=asyncio.run(canonical_loop_case(c.origin,f))
        result.update(unrelated_routines=extra,setup_seconds=setup_seconds,canonical_admission=admission)
        if dest:=os.environ.get('RESTORE_CANONICAL_LOOP_RECEIPTS'):
            p=Path(dest);p.mkdir(parents=True,exist_ok=True);(p/(str(extra)+'.json')).write_text(json.dumps(result,indent=2,sort_keys=True)+'\n')
        record_property('warm_canonical_loop',result['summary'])
        # Existing250ms foreground/read contract; completion remains separately reported.
        violations=[(r['phase'],r['iteration'],k,r[k]) for r in result['samples'] if not r['heavy_observer'] for k in ('foreground_seconds','source_readback_seconds','reference_readback_seconds') if r[k]>.25]
        assert violations==[],violations
        assert all(row['repeated_reads']==0 for sample in result['samples'] if sample['heavy_observer']
                   for row in sample['index_snapshot'].values()), [s['index_snapshot'] for s in result['samples'] if s['heavy_observer']]


def test_outgoing_reference_rows_use_existing_selected_records(tmp_path):
    from tests.test_current_rename_mixed_universe import mixed_owner
    with mixed_owner(tmp_path) as (c,f,current,document,base,before):
        current=cc.import_current(current.store,symbols.capture(document),current.original,expected_parent=base)
        all_refs=c.call('query',kind='references',direction='both')['items']
        assert {r['source_offset'] for r in all_refs}>={0,4,12}
        def forbidden(*a,**kw):raise AssertionError('coordinate reference read materialized whole owner/namespace')
        with patch.object(cc.CurrentDefinitions,'document',forbidden),patch.object(symbols,'materialize',forbidden):
            for offset in (0,4,5,10,12,13):
                value=c.call('query',kind='references',source_offset=offset,direction='outgoing',expected_revision=current.revision)
                assert value['items']==[r for r in all_refs if r['source_offset']==offset]
                assert value['revision']==current.revision
        # Incoming queries still have to find every retained source owner.
        incoming=c.call('query',kind='references',source_offset=10,direction='incoming')
        assert {r['source_offset'] for r in incoming['items']}=={4,12}


def test_selected_outgoing_reference_refuses_stale_and_corrupt_inputs(tmp_path):
    from tests.test_current_rename_mixed_universe import mixed_owner
    with mixed_owner(tmp_path) as (c,f,current,document,base,before):
        current=cc.import_current(current.store,symbols.capture(document),current.original,expected_parent=base)
        base=current.revision
        note=mutate(c,'comment.edit',{'text':'Reference freshness control.'},offset=8)
        with pytest.raises(OperationRefusal,match='stale'):
            c.call('query',kind='references',source_offset=4,direction='outgoing',expected_revision=base)
        undo(c,note['action']);assert c.ready()['revision']==base
        row=symbols.source_unit_at(current,4)[3][1];descriptor=current.manifest['groups'][symbols.GROUP]['chunks'][f"u:{4:08x}:{row['source_symbol_row']:08x}"]
        path=current.store.root/'objects'/(descriptor['sha256']+'.json');data=path.read_bytes();mode=path.stat().st_mode;path.chmod(mode|0o200)
        try:
            path.write_bytes(bytes([data[0]^1])+data[1:])
            with pytest.raises(OperationRefusal,match='bytes|identity|hash'):
                c.call('query',kind='references',source_offset=4,direction='outgoing',expected_revision=base)
        finally:path.write_bytes(data);path.chmod(mode)
        original=f['original'];data=original.read_bytes();mode=original.stat().st_mode;original.chmod(mode|0o200)
        try:
            original.write_bytes(bytes([data[0]^1])+data[1:])
            with pytest.raises(OperationRefusal,match='original|input|bytes'):
                c.call('query',kind='references',source_offset=4,direction='outgoing',expected_revision=base)
        finally:original.write_bytes(data);original.chmod(mode)
        assert c.call('query',kind='references',source_offset=4,direction='outgoing')['items'][0]['target_offset']==10
        assert c.ready()['revision']==base and source(c)==before


def test_selected_outgoing_reference_preserves_native_policy_binding(tmp_path):
    from tests.test_current_rename_mixed_universe import mixed_owner
    with mixed_owner(tmp_path) as (c,f,current,document,base,before):
        current=cc.import_current(current.store,symbols.capture(document),current.original,expected_parent=base)
        family='policy/custom_structs';types=current.value(family);types[0]['fields'][0]['name']='UnadmittedName'
        with current.store._lock(exclusive=True):
            bad=cc._publish(current.store,{**current.manifest,'groups':current.manifest['groups'].changed({family:cc._group(current.store.root,family.split('/'),types)})})
        with pytest.raises(OperationRefusal,match='policy.*changed'):
            c.call('query',kind='references',source_offset=4,direction='outgoing',expected_revision=bad['revision'])
        assert current.store.resolve_head()==bad['revision']
        with current.store._lock(exclusive=True):cc._publish(current.store,current.manifest)
        assert c.call('query',kind='references',source_offset=4,direction='outgoing')['items'][0]['target_offset']==10

@pytest.mark.parametrize('collision',[False,True],ids=['unrelated-name-composes','shared-name-conflicts'])
def test_two_normal_clients_bind_names_not_the_label_family(tmp_path,monkeypatch,collision,record_property):
    import threading
    from amiga_reversing.tools import definition_region_storage as regions,definition_type_scopes as scopes
    with admitted_code_owner(tmp_path,labels=1) as (first,f,current,_):
        second=Session(first.origin,f);base=first.ready()['revision'];before=source(first)
        proof=current.value(scopes.PREFIX+'Pair')
        entered,release=threading.Event(),threading.Event();evaluate=regions.evaluate
        def gate(*a,**kw):
            out=evaluate(*a,**kw)
            if threading.current_thread() is not threading.main_thread() and not entered.is_set():
                entered.set();assert release.wait(30)
            return out
        monkeypatch.setattr(regions,'evaluate',gate)
        pending=mutate(first,'target.custom_struct_field.rename',{'struct_name':'Pair','offset':2,'name':'next'},wait_ready=False)
        try:
            assert entered.wait(20)
            assert second.ready()['revision']==base
            assert 'Pair_second' in second.call('inspect',source_offset=6)['instructions']['items'][0]['text']
            # A different source address, with either no shared name or the
            # actual nominal destination name produced by the pending save.
            foreground=mutate(second,'label.rename',{'name':'Pair_next' if collision else 'IndependentName'},offset=16,row_kind='label')
            assert first.ready()['revision']==foreground['revision']
        finally:release.set()
        if collision:
            with pytest.raises(OperationRefusal,match='conflict|changed|collision|composition') as refused:
                first.complete(pending)
            outcome=refused.value.payload
            assert outcome['status']=='failed' and outcome['outcome']=='conflict'
            assert outcome['discarded_work']==1 and outcome['retried_work']==0
            assert first.ready()['revision']==foreground['revision']
            assert 'Pair_second' in source(first) and 'Pair_next' in source(first)
        else:
            changed=first.complete(pending)
            assert proof['label_reads']['schema']==scopes.LABEL_DEPENDENCIES
            assert changed['job']['discarded_work']==0 and changed['job']['retried_work']==0
            outcome=changed['job']
            assert changed['job']['reconciliation']['ordinary_work']['whole_owner_document_materialized'] is False
            assert 'Pair_next' in source(first) and 'IndependentName' in source(first)
            assert normal.open_current(f['root'],project_root=ROOT).value(scopes.PREFIX+'Pair')==proof
        clean_reopen_agreement(first)
        with fresh_server() as (origin,_):
            fresh=Session(origin,f)
            assert source(fresh)==source(first)
            if not collision:
                undo(fresh,changed['action']);assert 'IndependentName' in source(fresh)
            undo(fresh,foreground['action']);assert fresh.ready()['revision']==base and source(fresh)==before
        record_property('two_client_names',{'collision':collision,'separate_clients':True,
            'same_server':True,'fresh_reopen_inverse':True,'no_discard_or_retry_unrelated':not collision,
            'discarded_work':outcome['discarded_work'],'retried_work':outcome['retried_work']})

@pytest.mark.parametrize('stale',[False,True],ids=['checked-transition','stale-permission-refuses'])
def test_label_dependency_migration_checks_the_old_permission(tmp_path,stale,record_property):
    from amiga_reversing.tools import definition_type_scopes as scopes
    # Produce the actual preceding proof shape via the existing admission
    # producer. The native/source authority and engine are unchanged.
    binder=scopes.bind_label_boundaries
    with patch.object(scopes,'bind_label_boundaries',lambda record,groups:record):
        with admitted_code_owner(tmp_path) as (c,f,current,_):
            key=scopes.PREFIX+'Pair';legacy=current.value(key)
            assert 'label_reads' not in legacy and 'source_globals/labels' in legacy['dependencies']
            base=current.revision;before=source(c)
            # Finish admission under the old contract, then use the normal
            # explicit metadata migration route under the current code.
            with patch.object(scopes,'bind_label_boundaries',binder):
                if stale:
                    damaged=json.loads(json.dumps(legacy));damaged['dependencies']['source_globals/labels']='f'*64
                    with current.store._lock(exclusive=True):
                        bad=cc._publish(current.store,{**current.manifest,'groups':current.manifest['groups'].changed({key:cc._group(current.store.root,current.manifest['groups'][key]['path'],damaged)})})
                    with pytest.raises(OperationRefusal,match='stale canonical permission'):
                        c.call('state',migrate_current_definitions=True,expected_revision=bad['revision'])
                    assert current.store.resolve_head()==bad['revision']
                    return
                saved=c.call('state',migrate_current_definitions=True,expected_revision=base)
                assert saved['semantic_analysis_runs']==0
                with pytest.raises(OperationRefusal,match='stale|revision'):
                    c.call('state',migrate_current_definitions=True,expected_revision=base)
                after=normal.open_current(f['root'],project_root=ROOT).value(key)
                assert after['label_reads']['schema']==scopes.LABEL_DEPENDENCIES
                assert {k:v for k,v in after.items() if k not in ('label_reads','dependencies')}=={k:v for k,v in legacy.items() if k!='dependencies'}
                assert after['dependencies']=={k:v for k,v in legacy['dependencies'].items() if k not in ('source_globals/labels','policy/seeded_code_labels')}
                assert source(c)==before
                change=mutate(c,'target.custom_struct_field.rename',{'struct_name':'Pair','offset':2,'name':'migrated_value'})
                assert 'Pair_migrated_value' in c.call('inspect',source_offset=6)['instructions']['items'][0]['text']
                clean_reopen_agreement(c)
                undo(c,change['action']);assert c.ready()['revision']==saved['revision'] and source(c)==before
                record_property('checked_label_transition',{'logical_permission_checked':True,'no_analysis':True,'source_exact':True})


def test_keyed_label_permission_has_positive_negative_and_owner_coverage(tmp_path):
    import copy
    from amiga_reversing.tools import definition_type_scopes as scopes
    with admitted_code_owner(tmp_path) as (c,f,current,_):
        proof=current.value(scopes.PREFIX+'Pair');before=source(c)
        assert scopes.current_dependencies(proof,current)
        routes=proof['label_reads']['routes'];assert routes
        for damage in ('omitted-positive','omitted-interval','owner','namespace','unknown-version'):
            changed=copy.deepcopy(proof)
            if damage=='omitted-positive':changed['label_reads']['routes'].pop(next(iter(routes)))
            elif damage=='omitted-interval':changed['label_reads']['ranges']=[]
            elif damage=='owner':changed['label_reads']['owner']='another-owner'
            elif damage=='namespace':changed['label_reads']['namespace']='another-namespace'
            else:changed['label_reads']['schema']='unknown-label-contract'
            assert not scopes.current_dependencies(changed,current),damage
        # A previously empty address is in the authenticated interval proof.
        group=current.manifest['groups']['source_globals/labels'];key='00000000:00000008'
        assert key not in group['chunks']
        altered={**group,'chunks':group['chunks'].changed({key:next(iter(routes.values()))})}
        groups=current.manifest['groups'].changed({'source_globals/labels':altered})
        with pytest.raises(ValueError,match='label boundary dependency changed'):
            scopes.check_label_boundaries(proof,groups)
        # Same-size mutation of an ACTUALLY consumed positive body cannot be
        # hidden behind a still-valid immutable route descriptor.
        descriptor=next(iter(routes.values()));path=current.store.root/'objects'/(descriptor['sha256']+'.json')
        data=path.read_bytes();mode=path.stat().st_mode
        try:
            path.chmod(mode|0o200);path.write_bytes(data[:-1]+bytes([data[-1]^1]))
            assert not scopes.current_dependencies(proof,current)
            with pytest.raises(OperationRefusal,match='bytes|hash|identity|digest'):
                mutate(c,'target.custom_struct_field.rename',{'struct_name':'Pair','offset':2,'name':'must_not_publish'})
            assert current.store.resolve_head()==current.revision
        finally:path.write_bytes(data);path.chmod(mode)
        assert source(c)==before


def _without_type_permission(client,current,name='Pair'):
    from amiga_reversing.tools import definition_type_scopes as scopes
    key=scopes.PREFIX+name
    with current.store._lock(exclusive=True):
        cc._publish(current.store,{**current.manifest,'groups':current.manifest['groups'].changed({},removed=[key])})
    return client.ready()['revision']


@pytest.mark.parametrize('disk',[False,True],ids=['raw','disk'])
@pytest.mark.parametrize('conflict',[False,True],ids=['disjoint-note','true-type-conflict'])
def test_wider_owned_recovery_is_off_lock_and_atomic(tmp_path,monkeypatch,disk,conflict,record_property):
    import threading
    from amiga_reversing.tools import definition_checkpoint as dc,definition_resources as resources
    from tests.test_accepted_call_boundary import normal_edit
    from tests.test_restore_caller_session import MemberSession
    with admitted_code_owner(tmp_path,disk=disk) as (first,f,current,_):
        second=MemberSession(first.origin,f) if disk else Session(first.origin,f)
        base=_without_type_permission(first,current);before=source(first)
        entered,release=threading.Event(),threading.Event();native=dc.reconcile_artifact;calls=[]
        import contextlib
        from amiga_reversing.tools.definition_revisions import RevisionStore
        locking=RevisionStore._lock;held=threading.local()
        @contextlib.contextmanager
        def observed_lock(store,*,exclusive):
            with locking(store,exclusive=exclusive):
                old=getattr(held,'exclusive',False);held.exclusive=old or exclusive
                try:yield
                finally:held.exclusive=old
        monkeypatch.setattr(RevisionStore,'_lock',observed_lock)
        def gate(*args,**kwargs):
            frame=resources.current();assert frame is not None and not getattr(held,'exclusive',False)
            artifact,captured,elapsed=native(*args,**kwargs)
            calls.append({'control':bool(kwargs.get('control')),'facts':len(captured.get('facts',[])),
                'owned':captured.get('output_ownership'),'native_seconds':elapsed})
            if not entered.is_set():entered.set();assert release.wait(30)
            return artifact,captured,elapsed
        monkeypatch.setattr(dc,'reconcile_artifact',gate)
        pending=normal_edit(first,'target.custom_struct_field.rename',{'struct_name':'Pair','offset':2,'name':'recovered'},wait=False)
        try:
            assert entered.wait(20)
            status=second.call('state',state_scope='job',job_id=pending['job']['job_id'])
            assert status['current_evidence'] is False and status['job']['status']=='running'
            assert second.ready()['revision']==base
            text=second.call('inspect',source_offset=6)['instructions']['items'][0]['text']
            assert 'Pair_second' in text and 'Pair_recovered' not in text
            foreground=(normal_edit(second,'target.custom_struct_field.rename',{'struct_name':'Pair','offset':2,'name':'foreground'}) if conflict
                else mutate(second,'comment.edit',{'text':'Independent note during wider recovery.'},offset=4))
            assert first.ready()['revision']==foreground['revision'] and not release.is_set()
        finally:release.set()
        if conflict:
            with pytest.raises(OperationRefusal,match='conflict|changed|composition') as error:first.complete(pending)
            result=error.value.payload
            assert result['status']=='failed' and result['discarded_work']==1 and result['retried_work']==0
            assert 'Pair_foreground' in source(first) and 'Pair_recovered' not in source(first)
            assert first.ready()['revision']==foreground['revision']
        else:
            changed=first.complete(pending);result=changed['job']
            assert result['discarded_work']==0 and result['retried_work']==0
            assert result['reconciliation']['ordinary_work']['whole_owner_document_materialized'] is True
            assert len(calls)==1,'wider native job was discarded/repeated for an unrelated note'
            assert 'Pair_recovered' in source(first) and 'Independent note during wider recovery.' in source(first)
        if disk:__import__('tests.test_restore_region_disk',fromlist=['clean_disk']).clean_disk(first)
        else:clean_reopen_agreement(first,control_occurrences=True)
        with fresh_server() as (origin,_):
            fresh=MemberSession(origin,f) if disk else Session(origin,f)
            assert source(fresh)==source(first)
            if not conflict:
                undo(fresh,changed['action']);assert 'Independent note during wider recovery.' in source(fresh)
            undo(fresh,foreground['action']);assert fresh.ready()['revision']==base and source(fresh)==before
        record_property('wider_atomic_recovery',{'disk':disk,'conflict':conflict,'native':calls,
            'discarded_work':result['discarded_work'],'retried_work':result['retried_work'],
            'foreground_completed_before_release':True,'fresh_inverse_exact':True})


@pytest.mark.parametrize('disk',[False,True],ids=['raw','disk'])
@pytest.mark.parametrize('damage',['missing','incompatible','counts','facts','body'])
def test_wider_recovery_rejects_invalid_native_contribution(tmp_path,monkeypatch,disk,damage):
    from amiga_reversing.tools import definition_checkpoint as dc
    from tests.test_accepted_call_boundary import normal_edit
    with admitted_code_owner(tmp_path,disk=disk) as (c,f,current,_):
        base=_without_type_permission(c,current);before=source(c);native=dc.reconcile_artifact;seen=[]
        def corrupt(*a,**kw):
            artifact,captured,elapsed=native(*a,**kw);seen.append(1)
            assert captured['output_ownership']['complete'] is True
            if damage=='missing':captured.pop('output_ownership')
            elif damage=='incompatible':captured['output_ownership']={**captured['output_ownership'],'schema':'unqualified-producer'}
            elif damage=='counts':captured['output_ownership']={**captured['output_ownership'],'facts':captured['output_ownership']['facts']+1}
            elif damage=='facts':
                rows=[dict(row) for row in captured['facts']]
                rows[0]['confidence']=1 if rows[0]['confidence']!=1 else 2
                captured['facts']=rows # same count, different actual producer output
            else:
                body=captured['owned_body_output'];captured['owned_body_output']={**body,'scope':{**body['scope'],'end':body['scope']['end']-1}}
            return artifact,captured,elapsed
        monkeypatch.setattr(dc,'reconcile_artifact',corrupt)
        with pytest.raises(OperationRefusal,match='ownership|capture|native.*body|contribution'):
            normal_edit(c,'target.custom_struct_field.rename',{'struct_name':'Pair','offset':2,'name':'must_not_publish'})
        assert seen==[1] and c.ready()['revision']==base and source(c)==before


@pytest.mark.parametrize('disk',[False,True],ids=['raw','disk'])
def test_active_context_uses_the_same_wider_owned_capture(tmp_path,call_routine,disk,record_property):
    from tests.test_accepted_call_boundary import normal_active_call,normal_edit,normal_owner,instruction_text,clean_context_agreement
    from tests.test_restore_caller_session import MemberSession
    from amiga_reversing.tools import definition_checkpoint as dc,definition_type_scopes as scopes
    with normal_active_call(tmp_path,call_routine.document()['policy'],disk) as (c,f,_):
        normal_edit(c,'target.custom_struct_field.rename',{'struct_name':'Cell','offset':4,'name':'admitted_value'})
        current=normal_owner(f,disk);base=_without_type_permission(c,current,'Cell');before=source(c)
        saved=normal_edit(c,'target.custom_struct_field.rename',{'struct_name':'Cell','offset':4,'name':'wider_value'})
        assert saved['job']['reconciliation']['ordinary_work']['whole_owner_document_materialized'] is True
        assert 'Cell_wider_value' in instruction_text(c,12) and 'Cell_wider_value' in instruction_text(c,18)
        assert scopes.current_dependencies(normal_owner(f,disk).value(scopes.PREFIX+'Cell'),normal_owner(f,disk))
        clean_context_agreement(f,disk)
        with fresh_server() as (origin,_):
            fresh=MemberSession(origin,f);assert source(fresh)==source(c)
            undo(fresh,saved['action']);assert fresh.ready()['revision']==base and source(fresh)==before
        record_property('active_wider_owned',{'disk':disk,'full_recovery':True,'reconciliation':saved['job']['reconciliation']})


@pytest.mark.parametrize('missing',['ownership','sink'])
def test_reused_native_capture_requires_owned_import_and_callback(call_routine,monkeypatch,missing):
    from amiga_reversing.tools import definition_checkpoint as dc
    dll=dc.cb._platform_file_dll(dc.ROOT);native=dll.platform_file_definition_reconcile_raw_path_create
    def broken(*args):
        native.argtypes=broken.argtypes;native.restype=broken.restype
        io=args[-2]._obj
        assert io.capture and io.control_output_owned and io.capture_ownership
        if missing=='ownership':io.control_output_owned=0
        else:io.capture_ownership=dc.OwnershipSink()
        return native(*args)
    monkeypatch.setattr(dll,'platform_file_definition_reconcile_raw_path_create',broken)
    with pytest.raises(ValueError,match='native definition constructor refused'):
        dc.reconcile_artifact(call_routine.document(),call_routine.original)
