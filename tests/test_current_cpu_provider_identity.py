"""A matching result cannot hide a different executed simulator image."""
import pytest

from tests.restore_workflow.cases import OperationRefusal
from tests.restore_workflow.evidence_operations import legacy_reviewed_contract
from tests.restore_workflow.fixture import fresh_server, project_fixture, real_server
from tests.restore_workflow.run import Session
from tests.test_restore_native_authority import _tool_root


def test_current_cpu_uses_the_admitted_execution_image(tmp_path,monkeypatch):
    with project_fixture() as fixture:
        with real_server() as origin:
            c=Session(origin,fixture)
            legacy_reviewed_contract(c)
            head=c.call('state',migrate_current_definitions=True)['revision']
        native,tool=_tool_root(tmp_path)
        with monkeypatch.context() as patch:
            patch.setenv('AMIGA_C_BACKEND_DLL_ROOT',str(native))
            with fresh_server() as (origin,_):
                c=Session(origin,fixture)
                assert c.call('behaviour',expected_revision=head,contract_id='synthetic.helper.word.v1')['status']=='pass'
            # A valid ELF with the same exported CPU ABI and code but a different
            # image identity. A return-value comparison alone cannot reject it.
            other=tool.with_name('other-simulator.so')
            other.write_bytes(tool.read_bytes()+b'\0')
            alias=tool.with_name('platform_disk_lib.dll');alias.unlink();alias.symlink_to(other.name)
            control={}
            with fresh_server(scope_control=control) as (origin,_):
                c=Session(origin,fixture)
                result=c.call('behaviour',expected_revision=head,contract_id='synthetic.helper.word.v1')
                observed=control['resource']('native_images')
                assert result['status']=='pass'
                assert {row['sha256'] for row in observed['images']}=={result['identities']['backend']}, {
                    'reported_backend':result['identities']['backend'],
                    'actual_loaded_images':[row['sha256'] for row in observed['images']]}
            tool.write_bytes(tool.read_bytes()+b'\0')
            with fresh_server() as (origin,_):
                c=Session(origin,fixture)
                with pytest.raises(OperationRefusal,match='incompatible current state backend'):
                    c.call('behaviour',expected_revision=head,contract_id='synthetic.helper.word.v1')
