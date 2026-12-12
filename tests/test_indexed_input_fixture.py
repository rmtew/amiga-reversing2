"""Native admission control for the retained indexed-input fixture's SDK base."""
import pytest
from amiga_reversing.tools import definition_checkpoint as dc


def test_retained_indexed_fixture_uses_canonical_sdk_base(tmp_path):
    original=tmp_path/'original.bin';original.write_bytes(bytes.fromhex('30104e75'))
    def policy(base):
        return {'entry_register_seeds':[{'entry_offset':0,'hunk':0,'register':'A0','kind':'hardware_indexed',
          'hardware_indexed':{'base_symbol':base,'index_register':'D0','stride':2,'index_values':[0,1]}}]}
    with pytest.raises(ValueError,match='entry register seed'):
        dc.migrate(original,policy('CUSTOM'),member='public',source_revision='fixture',load_address=0x1000,entry_address=0x1000)
    _,artifact,_=dc.migrate(original,policy('_custom'),member='public',source_revision='fixture',load_address=0x1000,entry_address=0x1000)
    artifact.close()
