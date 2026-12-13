"""Current byte evidence carries exact root generations, not only logical IDs."""
import pytest
from unittest.mock import patch
from tests.test_restore_shared_comment_writer import edit

from amiga_reversing.disasm import restoration_current as normal,restoration_verification as receipts
from amiga_reversing.tools.definition_root_selection import RootPin
from tests.restore_workflow.fixture import ROOT, real_server
from tests.restore_workflow.persistent_session import fixture_case
from tests.restore_workflow.run import Session


@pytest.mark.parametrize('disk',[False,True])
def test_normal_byte_receipt_transports_exact_root_and_refuses_rebound_proof(tmp_path,disk,record_property):
    from tests.test_restore_region_disk import selected
    from amiga_reversing.disasm.restoration_probe_source import FrozenProbeSource
    with fixture_case(tmp_path,disk) as (f,route),real_server() as origin:
        c=Session(origin,f);base=c.call('state',migrate_current_definitions=True,**route)['revision']
        if disk:
            project,current=selected({**f,'media_paths':route['media_paths']})
            proof=c.call('verify_member',expected_revision=base,**route)
            assert proof['definition_root_pin']==project.root_binding.record()
            assert proof['owner_root_pin']==current.root_binding.record()
            member_target=f['target']+'__member__main'
            byte_proof=receipts.load_receipt(member_target,proof['member_verification_id'])
            frozen=FrozenProbeSource(current,f['target'],base,owner='main',project=project)
        else:
            current=normal.open_current(f['root'],project_root=ROOT)
            selections=[];real_export=normal.export
            def export(*args,**kwargs):
                selections.append(args[2]['revision']);return real_export(*args,**kwargs)
            with patch.object(normal,'export',export):proof=c.call('verify',expected_revision=base)
            assert selections==[current.root_binding], 'verifier reselected a logical root instead of its exact generation'
            byte_proof=proof;member_target=f['target']
            frozen=FrozenProbeSource(current,f['target'],base)
        assert byte_proof['definition_root_pin']==current.root_binding.record()
        assert receipts._verified_receipt(member_target,current.revision,byte_proof,current=current)['receipt_id']==byte_proof['receipt_id']
        assert frozen.verified_payload(proof)['output_sha256']==byte_proof['output_sha256']
        for change in ('missing','snapshot','revision'):
            bad={k:v for k,v in byte_proof.items() if k not in ('receipt_id','definition_root_pin')}
            if change!='missing':
                pin=current.root_binding
                bad['definition_root_pin']=RootPin('f'*64 if change=='revision' else pin.revision,
                    'e'*64 if change=='snapshot' else pin.snapshot).record()
            saved=receipts._persist(member_target,bad)
            with pytest.raises(ValueError,match='root pin'):
                receipts._verified_receipt(member_target,current.revision,saved,current=current)
            wrapped={**proof,'member_verification_id':saved['receipt_id']} if disk else saved
            if disk:wrapped=receipts._persist(f['target'],{k:v for k,v in wrapped.items() if k!='receipt_id'},project_root=ROOT)
            with pytest.raises(ValueError,match='root pin'):frozen.verified_payload(wrapped)
        if disk:
            for field in ('definition_root_pin','owner_root_pin'):
                bad={**proof,field:RootPin('d'*64,'c'*64).record()};bad.pop('receipt_id',None)
                bad=receipts._persist(f['target'],bad,project_root=ROOT)
                with pytest.raises(ValueError,match='root pin'):frozen.verified_payload(bad)
        saved_edit=edit(c,route,6,'Live work while old byte reader remains pinned.')
        assert saved_edit['revision']!=base
        frozen.fresh()
        assert frozen.verified_payload(proof)['output_sha256']==byte_proof['output_sha256']
        undone=c.call('rollback',expected_revision=saved_edit['revision'],action_id=saved_edit['action']['action_id'],**route)
        assert undone['revision']==base
        assert frozen.verified_payload(proof)['receipt_id']==byte_proof['receipt_id']
        import json
        receipt_bytes=len(json.dumps(byte_proof,sort_keys=True,separators=(',',':')).encode())
        old_bytes=len(json.dumps({k:v for k,v in byte_proof.items() if k!='definition_root_pin'},sort_keys=True,separators=(',',':')).encode())
        record_property('exact_root_receipt',{'disk':disk,'receipt_bytes':receipt_bytes,'added_pin_bytes':receipt_bytes-old_bytes,'logical_revision':base,
            'owner_root_pin':current.root_binding.record(),'byte_receipt_id':byte_proof['receipt_id'],
            'wrong_missing_rehashed_proof':'refused','independent_bytes_exact':byte_proof['exact']})


def test_normal_file_publication_carries_exact_project_generation(tmp_path):
    from tests.test_restore_region_disk import selected
    from amiga_reversing.disasm import restoration_source_publication as publication
    from amiga_reversing.tools import definition_checkpoint as dc
    with fixture_case(tmp_path,True) as (f,route),real_server() as origin:
        c=Session(origin,f);base=c.call('state',migrate_current_definitions=True,**route)['revision']
        output=tmp_path/'frozen-files'
        published=c.call('regenerate',expected_revision=base,output=str(output),**route)
        project,_=selected({**f,'media_paths':route['media_paths']})
        record=published['source_publication']
        assert record['schema']=='restore-frozen-source-directory-v2'
        assert record['definition_root_pin']==project.root_binding.record()
        package=c.call('export',revision=base,binary_assets=True)['package']
        assert publication.load(output,project,package)[1]==record
        # A self-hashed record with the same logical revision/package cannot
        # rebind a frozen directory to a different physical root generation.
        path=output/publication.BINDING;before=path.read_bytes()
        for replacement in (None,RootPin(base,'f'*64).record()):
            bad=dict(record)
            if replacement is None:bad.pop('definition_root_pin')
            else:bad['definition_root_pin']=replacement
            path.write_bytes(dc.canonical(dc.seal(bad)))
            with pytest.raises(ValueError,match='stale or wrong-owner'):publication.load(output,project,package)
        path.write_bytes(before)
        assert publication.load(output,project,package)[1]==record


def test_component_reuse_does_not_refresh_missing_or_wrong_root_pins(tmp_path):
    from unittest.mock import patch
    from tests.test_current_component_composition import two_owner_project,certificate_ids,remove_field
    from amiga_reversing.disasm import restoration_current_disk as disk_route
    from amiga_reversing.tools.definition_project_index import OwnerIndex
    from tests.restore_workflow.cases import OperationRefusal
    with two_owner_project(tmp_path) as f,real_server() as origin:
        c=Session(origin,f);base=c.call('state',migrate_current_definitions=True,media_paths=f['media_paths'])['revision']
        baseline=c.call('verify',scope='components',expected_revision=base)
        assert baseline['definition_root_pin']['revision']==base
        old=receipts.load_receipt(f['target'],certificate_ids(f,baseline)['main'],project_root=ROOT)
        changed=remove_field(c,'main');head=changed['revision']
        with patch.object(disk_route,'_verify_member',side_effect=AssertionError('bad evidence triggered assembly')):
            for value in (None,RootPin(base,'f'*64).record()):
                forged={k:v for k,v in baseline.items() if k not in ('receipt_id','definition_root_pin')}
                if value is not None:forged['definition_root_pin']=value
                bad=receipts._persist(f['target'],forged,project_root=ROOT)
                with pytest.raises(OperationRefusal,match='root pin|never committed'):
                    c.call('verify',scope='components',expected_revision=head,base_verification_id=bad['receipt_id'])
            for field in ('definition_root_pin','owner_root_pin'):
                forged={k:v for k,v in old.items() if k not in ('receipt_id',field)}
                bad=receipts._persist(f['target'],forged,project_root=ROOT)
                index=OwnerIndex(f['root']/'.restore-current',baseline['component_receipts']).with_value('main',bad['receipt_id'])
                bad_base=receipts._persist(f['target'],{k:v for k,v in {**baseline,'component_receipts':index.descriptor}.items() if k!='receipt_id'},project_root=ROOT)
                with pytest.raises(OperationRefusal,match='root pin'):
                    c.call('verify',scope='components',expected_revision=head,base_verification_id=bad_base['receipt_id'])
        actual=c.call('verify',scope='components',expected_revision=head,base_verification_id=baseline['receipt_id'])
        assert actual['affected_canonical_owners']==['main'] and actual['reused_owner_count']==2
        assert actual['definition_root_pin']['revision']==head
