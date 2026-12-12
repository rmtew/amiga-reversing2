"""Bulk seeding preserves mapped-memory bounds, known bytes and write policy."""
import ctypes
import pytest
from amiga_reversing.disasm.mapped_execution import MappedExecution

def bare_memory():
 c=MappedExecution.__new__(MappedExecution)
 c.memory=(ctypes.c_uint8*32)(*([0xa5]*32));c.known=bytearray(32);c.writable=bytearray([1,0]*16);c.failed=False
 return c

@pytest.mark.parametrize('data',(b'\x00\xff\x80',bytearray(b'\x00\xff\x80'),memoryview(b'\x00\xff\x80'),[0,255,128]))
def test_seed_copies_exact_bytes_and_marks_only_seeded_range(data):
 c=bare_memory();policy=bytes(c.writable);c.seed(7,data)
 assert bytes(c.memory)==b'\xa5'*7+b'\x00\xff\x80'+b'\xa5'*22
 assert c.known==bytearray(7)+bytearray(b'\1'*3)+bytearray(22) and bytes(c.writable)==policy
 assert c.read(7,3)==b'\x00\xff\x80'
 with pytest.raises(ValueError,match='unknown'):c.read(6,4)
 c.seed(8,b'XY');assert c.read(7,3)==b'\x00XY'

@pytest.mark.parametrize('address,data',((-1,b'X'),(32,b'X'),(31,b'XX'),(True,b'X')))
def test_invalid_span_does_not_touch_memory_or_policy(address,data):
 c=bare_memory();before=(bytes(c.memory),bytes(c.known),bytes(c.writable))
 with pytest.raises(ValueError,match='outside'):c.seed(address,data)
 assert (bytes(c.memory),bytes(c.known),bytes(c.writable))==before


def test_empty_end_seed_and_failed_state_keep_original_contract():
 c=bare_memory();c.seed(32,b'');assert not any(c.known)
 c.failed=True
 with pytest.raises(ValueError,match='failed execution'):c.seed(0,b'X')
 assert bytes(c.memory)==b'\xa5'*32 and not any(c.known)


@pytest.mark.parametrize('restricted',[False,True])
def test_optional_accepted_fetch_scope_does_not_equate_known_bytes_with_code(restricted):
 from amiga_reversing.disasm.mapped_execution import MappedExecutionFailure
 cpu=MappedExecution(256,executable_ranges=[(0x10,0x12)] if restricted else None)
 cpu.seed(0x10,bytes.fromhex('70074e71'))
 if restricted:
  with pytest.raises(MappedExecutionFailure) as failure:cpu.run(0x10,0x14,4)
  assert failure.value.failures[0][-1]=='unaccepted instruction fetch'
  assert failure.value.stop_pc==0x12 and cpu.failed
 else:
  assert cpu.run(0x10,0x14,4)['steps']==2 and cpu.cpu.d[0]==7


@pytest.mark.parametrize('allowed',[False,True])
def test_native_store_obeys_declared_write_extent(allowed):
 from amiga_reversing.disasm.mapped_execution import MappedExecutionFailure
 cpu=MappedExecution(256,executable_ranges=[(0x10,0x18)])
 cpu.seed(0x10,bytes.fromhex('33fc123400000060'))
 cpu.seed(0x60,b'\0\0')
 if allowed:
  cpu.allow_write(0x60,2)
  assert cpu.run(0x10,0x18,4)['writes']==1 and cpu.read(0x60,2)==b'\x12\x34'
 else:
  with pytest.raises(MappedExecutionFailure) as failure:cpu.run(0x10,0x18,4)
  assert failure.value.failures[0][-1]=='forbidden write' and cpu.failed
