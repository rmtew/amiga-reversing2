"""A saved native memory report never certifies another source generation."""
import copy
import pytest
from tests.restore_workflow.fixture import fixture_backend,project_fixture,real_server
from tests.restore_workflow.run import Session
from tests.restore_workflow.families import pointer_fixture,act
from tests.restore_workflow.cases import OperationRefusal
from amiga_reversing.tools.definition_append_current import AppendCurrent


@pytest.mark.parametrize('damage',['missing','input','source'])
def test_normal_memory_region_read_refuses_incomplete_or_stale_native_report(damage,monkeypatch):
    with fixture_backend('append-first'),project_fixture() as fixture,real_server() as origin:
        with pointer_fixture(Session(origin,fixture)) as client:
            saved=act(client,'target.memory_region.add',{'region_id':'area','name':'area',
                'runtime_address':0x3000,'size':8,'alignment':2,'source_domain':'runtime_only',
                'memory_class':'cpu_ram','lifetime':'persistent','dma_access':'none'})
            good=client.call('query',kind='memory_regions',expected_revision=saved['revision'])
            assert good['items'][0]['references']
            snapshot=AppendCurrent._source_snapshot
            def stale(current,*args,**kw):
                document,protection=snapshot(current,*args,**kw)
                document=copy.deepcopy(document)
                if damage=='missing':document.pop('source_dependencies')
                elif damage=='input':document['source_dependencies']['input']={'sha256':'0'*64,'size':0}
                else:document['source_selections'][0]['source_size']+=2
                return document,protection
            with monkeypatch.context() as local:
                local.setattr(AppendCurrent,'_source_snapshot',stale)
                with pytest.raises(OperationRefusal,match='analysis_not_ready'):
                    client.call('query',kind='memory_regions',expected_revision=saved['revision'])
            assert client.ready()['revision']==saved['revision']
            assert client.call('query',kind='memory_regions',expected_revision=saved['revision'])==good
