"""A broken accepted definition is not an unclassified instruction candidate."""
import pytest
from tests.restore_workflow.run import Session
from tests.restore_workflow.fixture import project_fixture,real_server
from tests.restore_workflow.local_scope_plans import ASM,FIELDS,request,tree
from tests.restore_workflow.cases import OperationRefusal
from amiga_reversing.disasm import restoration_current_scopes as scopes


def test_planner_propagates_accepted_source_read_failure(tmp_path,monkeypatch):
    path=tmp_path/'source.s';path.write_text(ASM)
    with project_fixture(source_path=path,metadata_fields=FIELDS) as fixture,real_server() as origin:
        c=Session(origin,fixture);c.call('state',migrate_current_definitions=True);args=request(c,c.ready()['revision'])
        original=scopes.accepted_boundary
        def broken(current,offset):
            if offset==6:raise ValueError('controlled accepted-component integrity failure')
            return original(current,offset)
        monkeypatch.setattr(scopes,'accepted_boundary',broken)
        before=tree(fixture['root'])
        with pytest.raises(OperationRefusal,match='accepted-component integrity'):
            c.call('plan_local_scopes',**args)
        assert tree(fixture['root'])==before
