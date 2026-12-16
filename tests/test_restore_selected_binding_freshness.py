import pytest
from tests.test_restore_append_region_frontier import case,Client,admit
from tests.test_restore_authored_identity import change
from tests.restore_workflow.fixture import real_server
from tests.restore_workflow.cases import OperationRefusal
from amiga_reversing.tools import definition_owned_program as owned,definition_append_current as primary

@pytest.mark.parametrize('disk',[False,True])
def test_selected_identity_fresh_consumed_bytes(tmp_path,disk,monkeypatch):
    with case(tmp_path,disk) as (fixture,start),real_server() as origin:
        client=Client(origin,fixture);base=admit(client);publish=primary.AppendCurrent.publish_batch;restores=[]
        def mutate(current,batch):
            source=batch.group(owned.GROUP);key=owned.key(0,start+36)
            assert key in source.expected and key in source.logical_expected
            ref=current.store.find(current.tree,primary.rk(current.owner,owned.GROUP,key))
            with current.store.data.open('r+b') as stream:
                stream.seek(ref.offset+ref.size-1);old=stream.read(1)
                stream.seek(ref.offset+ref.size-1);stream.write(bytes([old[0]^1]));stream.flush()
            restores.append((current.store.data,ref.offset+ref.size-1,old))
            return publish(current,batch)
        try:
            with monkeypatch.context() as local:
                local.setattr(primary.AppendCurrent,'publish_batch',mutate)
                with pytest.raises(OperationRefusal,match='bytes differ|digest|changed'):
                    change(client,start,'target.custom_struct.rename',{'previous_name':'Pair','name':'RenamedPair'})
        finally:
            for path,offset,old in restores:
                with path.open('r+b') as stream:stream.seek(offset);stream.write(old);stream.flush()
        assert restores and client.call('state')['revision']==base
