"""Selected output extraction is separate from fresh whole-original custody."""
import pytest
from tests.restore_workflow.fixture import ROOT,fixture_backend,real_server
from tests.restore_workflow.persistent_session import fixture_case
from tests.restore_workflow.run import Session


def test_normal_selected_recovery_never_calls_whole_codec_or_recovery(tmp_path,monkeypatch):
    from amiga_reversing.disasm.disk_set import DiskSet
    from amiga_reversing.disasm.disk_codecs import ByteRanges
    from amiga_reversing.tools.definition_accepted_inputs import AcceptedInputs
    with fixture_backend('append-first'),fixture_case(tmp_path,True,extra_owners=32) as (fixture,route),real_server() as origin:
        c=Session(origin,fixture);base=c.call('state',migrate_current_definitions=True,**route)['revision']
        def forbidden(*a,**kw):raise AssertionError('ordinary selected request recovered whole disk/recipe')
        with monkeypatch.context() as patch:
            patch.setattr(DiskSet,'recover',forbidden);patch.setattr(ByteRanges,'extract',forbidden)
            patch.setattr(AcceptedInputs,'input_definitions',forbidden)
            row=c.call('inspect',member_id='return_view',source_offset=0,media_paths=route['media_paths'])
            assert row['canonical_owner']=='main' and row['owner_source_offset']==4
            main=c.call('inspect',source_offset=0,**route)
            edit=c.complete(c.call('interpret',expected_revision=base,**route,command_id='target.custom_struct_field.remove',
                context=main['target_context'],parameters={'struct_name':'Pair','offset':2},
                evidence={'reason':'Actual selected physical recovery.','evidence_refs':[main['locator']['row_key']]}),member_id='main')
            assert c.call('inspect',source_offset=0,**route)['revision']==edit['revision']
            c.call('rollback',member_id='main',expected_revision=edit['revision'],action_id=edit['action']['action_id'])
            assert c.call('state',**route)['revision']==base


@pytest.mark.parametrize('damage',['same_size','truncate','missing','unrelated','after_auth','after_auth_unrelated'])
def test_normal_selected_recovery_refuses_changed_original(tmp_path,monkeypatch,damage):
    from pathlib import Path
    from tests.restore_workflow.cases import OperationRefusal
    from amiga_reversing.disasm.disk_set import SelectedRecoveredMembers
    with fixture_backend('append-first'),fixture_case(tmp_path,True) as (fixture,route),real_server() as origin:
        c=Session(origin,fixture);base=c.call('state',migrate_current_definitions=True,**route)['revision']
        path=Path(route['media_paths']['dos']);raw=path.read_bytes()
        def change():
            data=bytearray(raw);data[910*512 if damage not in ('unrelated','after_auth_unrelated') else 0]^=1;path.write_bytes(data)
        if damage=='missing':path.unlink()
        elif damage=='truncate':path.write_bytes(raw[:-1])
        elif not damage.startswith('after_auth'):change()
        else:
            read=SelectedRecoveredMembers._read
            def changed(values,media,offset,size):
                if media=='dos':change()
                return read(values,media,offset,size)
            monkeypatch.setattr(SelectedRecoveredMembers,'_read',changed)
        with pytest.raises(OperationRefusal,match='identity|extent|No such|short|bytes'):
            c.call('inspect',source_offset=0,**route)
        with pytest.raises(OperationRefusal):
            c.call('export',revision=base,media_paths=route['media_paths'])
        path.write_bytes(raw)
        # HEAD did not move. A new normal request, not old extracted bytes,
        # authenticates the restored input and sees the original revision.
        monkeypatch.undo()
        assert c.call('inspect',source_offset=0,**route)['revision']==base


def test_selected_plan_has_one_action_owner_and_exact_cold_reconstruction(tmp_path):
    from amiga_reversing.disasm.disk_set import DiskSet
    from tests.restore_workflow.fixture import accepted_owner
    from amiga_reversing.tools.definition_accepted_inputs import P
    with fixture_backend('append-first'),fixture_case(tmp_path,True,extra_owners=8) as (fixture,route),real_server() as origin:
        original=DiskSet.load(fixture['root'],project_root=ROOT).input_definitions()
        c=Session(origin,fixture);c.call('state',migrate_current_definitions=True,**route)
        with accepted_owner({**fixture,'media_paths':route['media_paths']},member_id='main') as current:
            plan=current.store.project.plan
            assert plan.input_definitions()==original
            for media in plan.manifest['media']:
                assert 'outputs' not in media
                assert 'actions' not in plan.recipe_header(media['id'])
            values=current.store.project.callable_owner_values
            assert values.work['actions']==1 and set(values.outputs)=={'main'}
            assert values.work['payload_bytes']==plan.members['main']['size']
            assert values.work['auth_buffer_peak']<=values.AUTH_CHUNK
            assert values.work['auth_hash_bytes']==sum(m['size'] for m in plan.manifest['media'])
            with pytest.raises(KeyError):values['absent']
            assert values.work['actions']==1
            for key in current.store.keys(current.store.project.tree,P+'member/'):
                row=current.store.get(current.store.project.tree,key)
                assert set(row)=={'definition','placements'}
            before=dict(values.work)
            # Direct output equality to the independent whole codec, not a
            # synthetic receipt asserting its own metadata.
            full,_,_=DiskSet.from_input_definitions(fixture['root'],original,project_root=plan.project_root).recover(route['media_paths'])
            assert values['main']==full['main'] and values['return_view']==full['return_view']
            assert values.work==before


def test_normal_absence_member_only_and_bad_view_do_not_certify_disk(tmp_path,monkeypatch):
    from tests.restore_workflow.cases import OperationRefusal
    from tests.restore_workflow.fixture import accepted_owner
    from amiga_reversing.disasm.disk_set import SelectedRecoveredMembers
    with fixture_backend('append-first'),fixture_case(tmp_path,True) as (fixture,route),real_server() as origin:
        c=Session(origin,fixture);base=c.call('state',migrate_current_definitions=True,**route)['revision']
        with accepted_owner({**fixture,'media_paths':route['media_paths']},member_id='main') as current:data=current.raw
        complete=tmp_path/'main.bin';complete.write_bytes(data)
        short=tmp_path/'view.bin';short.write_bytes(data[4:6])
        def no_media(*a,**k):raise AssertionError('absent/member-only route authenticated disk media')
        with monkeypatch.context() as patch:
            patch.setattr(SelectedRecoveredMembers,'__init__',no_media)
            with pytest.raises(OperationRefusal,match='admitted member'):
                c.call('inspect',member_id='absent',source_offset=0,media_paths=route['media_paths'])
            args={'member_id':'return_view','input_mode':'member','member_paths':{'main':str(complete)}}
            view=c.call('inspect',source_offset=0,**args)
            assert view['canonical_owner']=='main' and view['owner_source_offset']==4
            for paths in ({'return_view':str(short)},{'main':str(short)},{'overlay':str(complete)}):
                with pytest.raises(OperationRefusal):c.call('inspect',source_offset=0,**{**args,'member_paths':paths})
            with pytest.raises(OperationRefusal):c.call('inspect',source_offset=2,**args)
            proof=c.call('verify_member',expected_revision=base,**args)
            assert proof['verification_scope']=='member' and proof['media_exact'] is None
            with pytest.raises(OperationRefusal):c.call('verify',expected_revision=base,**args)


@pytest.mark.parametrize('damage',['offset','size','digest','codec','overlap'])
def test_shared_codec_selected_action_validates_exact_inputs(damage):
    import copy
    from amiga_reversing.disasm.disk_codecs import ByteRanges,digest
    image=b'abcdWXYZ';action={'file':'record','size':4,'sha256':digest(image[:4]),'spans':[{'offset':0,'length':4}]}
    recipe={'kind':'byte_ranges','image_sha256':digest(image),'actions':[action]}
    _,full=ByteRanges.extract(image,recipe,project_root=None)
    assert ByteRanges.extract_action(lambda at,n:image[at:at+n],recipe,action,image_size=len(image),project_root=None)==full['record']
    bad=copy.deepcopy(action);header={k:v for k,v in recipe.items() if k!='actions'}
    if damage=='offset':bad['spans'][0]['offset']=4
    elif damage=='size':bad['size']=3
    elif damage=='digest':bad['sha256']='0'*64
    elif damage=='codec':header['kind']='unknown'
    else:bad['spans']=[{'offset':0,'length':2},{'offset':1,'length':2}]
    with pytest.raises(ValueError):ByteRanges.extract_action(lambda at,n:image[at:at+n],header,bad,image_size=len(image),project_root=None)


def test_original_disk_scale_observer_rejects_real_whole_recovery(tmp_path,monkeypatch):
    import contextlib
    from tests.restore_workflow.scaling import disk_scale_samples,evaluate
    from tests.restore_workflow.scope import measured,set_phase
    from amiga_reversing.tools.definition_accepted_inputs import AcceptedInputs
    with fixture_backend('append-first'),real_server() as origin:
        parent=Session(origin,{'root':tmp_path,'target':'unused-parent'})
        with contextlib.closing(disk_scale_samples(parent)) as samples:
            sample,fixture=next(samples)
            assert evaluate([sample],disk=True)==[]
            # The scale harness deliberately spawns a clean interpreter. Fault
            # the same admitted fixture through the real in-process server;
            # do not pretend a parent monkeypatch crossed that process boundary.
            monkeypatch.setattr(AcceptedInputs,'recover_selected',lambda plan,paths:plan.full().recover(paths)[0])
            with measured() as observed:
                set_phase('browse')
                Session(origin,fixture).call('inspect',member_id='main',source_offset=0)
            assert observed['browse:inspect']['codec_extractions']==2
            actual={**sample,'actual_scope':{**sample['actual_scope'],'browse:inspect':observed['browse:inspect']}}
            assert 'ordinary_request_recovers_whole_disk' in evaluate([actual],disk=True)
