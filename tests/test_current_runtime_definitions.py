"""Normal declared runtime scope, native consumers and conservative boundaries."""
import pytest

from amiga_reversing.disasm.manual_action_catalog import target_catalog_manual_payload


def test_remove_view_preflight_requires_exact_snapshot_coordinates():
    for stem in ('execution_view','runtime_observation_view'):
        with pytest.raises(ValueError,match='source_start, source_end, and base_addr'):
            target_catalog_manual_payload('target.'+stem+'.remove',{'execution_view_id':'known'})
        kind,payload=target_catalog_manual_payload('target.'+stem+'.remove',{
            'execution_view_id':'known','source_start':8,'source_end':12,'base_addr':0x5000})
        assert kind=='remove_manual_'+stem
        assert next(iter(payload.values()))=={'execution_view_id':'known','source_start':8,'source_end':12,'base_addr':0x5000}
