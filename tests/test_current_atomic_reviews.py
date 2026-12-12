"""Publication failure must leave no partially visible evidence object."""
import pytest
from amiga_reversing.disasm import restoration_verification as verification


def test_receipt_publication_is_atomic_and_keeps_prior_evidence(tmp_path,monkeypatch):
    target='public-receipt-fixture'
    prior=verification._persist(target,{'target_id':target,'kind':'fixture','value':1},project_root=tmp_path)
    directory=verification._directory(target,project_root=tmp_path)
    before={p.name:p.read_bytes() for p in directory.glob('*.json')}
    replace=verification.os.replace
    def interrupted(source,destination):
        if str(destination).endswith('.json'):raise OSError('controlled receipt publication interruption')
        return replace(source,destination)
    monkeypatch.setattr(verification.os,'replace',interrupted)
    with pytest.raises(OSError,match='controlled receipt'):
        verification._persist(target,{'target_id':target,'kind':'fixture','value':2},project_root=tmp_path)
    assert {p.name:p.read_bytes() for p in directory.glob('*.json')}==before
    assert not list(directory.glob('*.tmp'))
    assert verification.load_receipt(target,prior['receipt_id'],project_root=tmp_path)==prior
