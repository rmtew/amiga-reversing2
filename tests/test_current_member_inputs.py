"""Normal member-only current saves keep input and proof scope explicit."""
import tempfile
import shutil
from pathlib import Path
import pytest
from tests.test_disk_set import fixture
from tests.restore_workflow.fixture import ROOT,real_server,fresh_server
from tests.restore_workflow.run import Session
from tests.restore_workflow.cases import OperationRefusal


def test_member_file_save_reopen_inverse_tamper_and_receipt_scope(tmp_path):
    directory=Path(tempfile.mkdtemp(prefix='member_scope_',dir=ROOT/'targets'));directory.rmdir()
    try:
        _,directory,paths,_=fixture(tmp_path,project_root=ROOT,target_name=directory.name)
        f={'root':directory,'target':directory.name}
        original=tmp_path/'owner.bin';original.write_bytes(bytes.fromhex('70074e75'))
        bindings={'input_mode':'member','member_paths':{'main':str(original)},'member_id':'return_view'}
        with real_server() as origin:
            c=Session(origin,f);initial=c.call('state',migrate_current_definitions=True,media_paths=paths)
            for path in paths.values():Path(path).unlink()
            row=c.call('inspect',source_offset=0,**bindings)
            args={'command_id':'comment.edit','context':row['commands']['context'],
                'parameters':{'text':'Saved with authenticated canonical owner bytes, no media proof.'},
                'evidence':{'reason':'Public member-only save/reopen control.','evidence_refs':[row['locator']['row_key']]}}
            saved=c.call('interpret',expected_revision=row['revision'],**args,**bindings)
            assert c.call('state',**bindings)['owners']['overlay']==initial['owners']['overlay']
            with fresh_server() as (other,work):
                seen=Session(other,f).call('inspect',source_offset=0,**bindings)
                assert seen['comment']==args['parameters']['text'] and seen['revision']==saved['revision']
            assert not any(work.values())
            proof=c.call('verify_member',expected_revision=saved['revision'],**bindings)
            assert proof['verification_scope']=='member' and proof['media_exact'] is None
            assert proof['members']['main']['native_exact'] and proof['members']['main']['vasm_exact']
            from amiga_reversing.disasm import restoration_verification as rv
            payload=rv._verified_receipt(directory.name+'__member__main',proof['owner_revision'],
                {'receipt_id':proof['member_verification_id']})
            assert payload['output_sha256']==proof['members']['main']['sha256']
            with pytest.raises(OperationRefusal,match='stale_verification'):
                c.call('review',expected_revision=saved['revision'],verification_id=proof['receipt_id'],
                    action_id=saved['action']['action_id'],decision='accept',reason='A member proof cannot certify full media.',**bindings)
            with pytest.raises(OperationRefusal):c.call('verify',expected_revision=saved['revision'],**bindings)
            with pytest.raises(OperationRefusal):c.call('verify_member',expected_revision=saved['revision'],binary_assets=False,**bindings)
            with pytest.raises(OperationRefusal,match='exactly one input_mode'):
                c.call('verify_member',expected_revision=saved['revision'],media_paths=paths,**bindings)
            original.write_bytes(bytes.fromhex('70094e75'))
            with pytest.raises(OperationRefusal,match='SHA-256'):
                c.call('interpret',expected_revision=saved['revision'],**args,**bindings)
            original.write_bytes(bytes.fromhex('70074e75'))
            assert c.call('state',**bindings)['revision']==saved['revision']
            restored=c.call('rollback',expected_revision=saved['revision'],action_id=saved['action']['action_id'],**bindings)
            assert restored['revision']==initial['revision']
    finally:shutil.rmtree(directory,ignore_errors=True)
