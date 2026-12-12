"""Selected solver state copy work is measured, not inferred from node count."""

from amiga_reversing.tools import definition_routine_inputs as routines
from amiga_reversing.tools.definition_revisions import _pin_decoder
from tests.restore_workflow.fixture import project_fixture,real_server
from tests.test_restore_caller_session import MemberSession,normal_current,shared_storage_subsystem


def test_selected_state_copies_ignore_inactive_capacity(tmp_path,record_property):
    samples=[]
    for code,storage in ((0,0),(32,0),(0,32)):
        text,metadata,start,_=shared_storage_subsystem(code,storage,cyclic=True,outside=True)
        path=tmp_path/f'locality-{code}-{storage}.s';path.write_text(text)
        with project_fixture(source_path=path,metadata_fields=metadata) as fixture,real_server() as server:
            c=MemberSession(server,fixture);c.call('state',migrate_current_definitions=True)
            current=normal_current(fixture);doc=current.document();dll,_=_pin_decoder(doc['backend_sha256'])
            units=routines._units(current,start,start+38)
            result=routines._native_boundary(current.raw,units,doc['policy'],
                [{'register':'A0','struct_name':'Pair'},{'register':'A1','struct_name':'Pair'}],dll,0x1000)
            a=result['selected_allocations'];record_property('state_locality',{'code':code,'storage':storage,'allocations':a})
            assert a['node_bytes']==11*77520  # owned reservation remains explicit
            assert 'typed_state_copy_calls' in a,'native copy accounting is unavailable'
            assert a['typed_state_copy_calls']>0 and a['typed_state_copy_bytes']>0
            assert a['typed_state_copy_bytes']*2<a['typed_state_copy_capacity_bytes']
            assert a['node_state_live_bytes']*2<a['node_state_capacity_bytes']
            samples.append({k:v for k,v in a.items() if k!='decode_arena_owned_bytes'})
    assert samples[0]==samples[1]==samples[2]


def test_state_copy_preserves_live_cells_and_ignores_poisoned_tails(tmp_path):
    """Both shrink and full-capacity cases, with an independent byte oracle."""
    import subprocess
    from tests.restore_workflow.fixture import ROOT
    source=tmp_path/'packet.c'
    source.write_text(r'''
#include <string.h>
#include <stddef.h>
#include <assert.h>
#include "m68k_render_lookup_internal.h"
#include "m68k_typed_state_packet.h"
int main(void) {
  const size_t counts[]={0,1,31,32};
  for(size_t a=0;a<4;++a) for(size_t b=0;b<4;++b) for(size_t c=0;c<4;++c) {
    M68kRenderTypedState source,dest;
    memset(&source,0x3d,sizeof(source));memset(&dest,0xa5,sizeof(dest));
    source.stack_slot_count=counts[a];source.base_slot_count=counts[b];source.field_slot_count=counts[c];
    M68kTypedStateCopyWork work={0};typed_state_copy_work=&work;
    typed_state_copy(&dest,&source);
    assert(!memcmp(&dest,&source,offsetof(M68kRenderTypedState,stack_slots)));
#define CELL(member,count) \
    assert(dest.count==source.count); \
    assert(!memcmp(dest.member,source.member,source.count*sizeof(source.member[0]))); \
    if(source.count<32) assert(((unsigned char*)&dest.member[source.count])[0]==0xa5)
    CELL(stack_slots,stack_slot_count);CELL(base_slots,base_slot_count);CELL(field_slots,field_slot_count);
    assert(typed_state_first_changed_byte(&source,&dest)==sizeof(source));
    dest.memory_write_barriers^=1;
    assert(typed_state_first_changed_byte(&source,&dest)==offsetof(M68kRenderTypedState,memory_write_barriers));
    dest.memory_write_barriers^=1;
    if(a==3 && b==3 && c==3) assert(!memcmp(&source,&dest,sizeof(source)));
    assert(work.calls==1 && work.bytes==typed_state_live_bytes(&source));
    assert(work.capacity_bytes==sizeof(source));
    typed_state_copy(&dest,&dest);assert(work.calls==1);
    typed_state_zero_live(&source);
    assert(work.clear_calls==1 && work.clear_bytes==typed_state_live_bytes(&source));
    assert(work.clear_capacity_bytes==sizeof(source));
    /* Reset must not spend bandwidth on any inactive tail; old values cannot
     * become live again without an initializing slot constructor. */
    if(counts[a]) assert(((unsigned char*)&source.stack_slots[0])[0]==0x3d);
    if(counts[b]) assert(((unsigned char*)&source.base_slots[0])[0]==0x3d);
    if(counts[c]) assert(((unsigned char*)&source.field_slots[0])[0]==0x3d);
    typed_state_copy(&dest,&source);
    assert(!dest.stack_slot_count && !dest.base_slot_count && !dest.field_slot_count);
    assert(work.bytes==typed_state_live_bytes(&dest)+typed_state_live_bytes(&(M68kRenderTypedState){.stack_slot_count=counts[a],.base_slot_count=counts[b],.field_slot_count=counts[c]}));
    typed_state_copy_work=NULL;
  }
  return 0;
}
''')
    executable=tmp_path/'packet'
    subprocess.run(['cc','-std=c11','-fsanitize=undefined','-I',str(ROOT/'src'),str(source),'-o',str(executable)],check=True,capture_output=True,text=True)
    result=subprocess.run([str(executable)],capture_output=True,text=True)
    assert result.returncode==0,result.stderr


def _canonical_fixture_package(package):
    """Only the one-file synthetic fixture's generated owner identity varies."""
    import copy
    import hashlib
    from amiga_reversing.disasm.source_package import validate_source_package
    files=validate_source_package(package)
    manifest=copy.deepcopy(package['manifest'])
    target=manifest['target'];expected=target+'-vasm.s'
    assert set(files)=={expected} and manifest['source']==expected
    assert len(manifest['files'])==1 and manifest['files'][0]['kind']=='source'
    data=files[expected];header=b'; Target: '+target.encode()+b'\r\n'
    assert data.count(header)==1
    data=data.replace(header,b'; Target: SYNTHETIC\r\n',1)
    assert target.encode() not in data
    canonical='SYNTHETIC-vasm.s'
    manifest.update(target='SYNTHETIC',source=canonical)
    manifest['files'][0].update(path=canonical,size=len(data),sha256=hashlib.sha256(data).hexdigest())
    return {'manifest':manifest,'source_hex':data.hex()}


def test_fixture_package_comparison_preserves_body_and_exact_paths():
    import pytest
    from amiga_reversing.disasm.source_package import build_source_package
    def package(target,body):
        return build_source_package({'target':target,'filename':target+'-vasm.s',
            'source_text':'; Target: '+target+'\r\n'+body,'assembler_profile':'vasm',
            'metadata_hash':'a'*64,'target_identity_sha256':'b'*64},[],256)
    a=package('one',' moveq #7,d0\r\n');b=package('two',' moveq #7,d0\r\n')
    assert a!=b and _canonical_fixture_package(a)==_canonical_fixture_package(b)
    assert _canonical_fixture_package(a)!=_canonical_fixture_package(package('two',' moveq #8,d0\r\n'))
    bad=package('two',' moveq #7,d0\r\n');bad['files'][0]['path']='extra.s'
    with pytest.raises(ValueError):_canonical_fixture_package(bad)


def test_retained_flow_node_snapshot_owns_its_mutable_value(tmp_path):
    """counter_loop_prove retains/restores nodes by value, not borrowed state."""
    import subprocess
    from tests.restore_workflow.fixture import ROOT
    path=tmp_path/'snapshot.c'
    path.write_text(r'''
#include <assert.h>
#include <string.h>
#include "m68k_render_lookup_internal.h"
typedef struct PointerControl {M68kRenderTypedState *input;} PointerControl;
int main(void){
  M68kRenderTypedFlowNode node={0},saved;
  node.typed_in.addr_regs[0].known=1;node.typed_in.addr_regs[0].struct_id=7;
  saved=node;
  memset(&node.typed_in,0,sizeof(node.typed_in));
  node=saved;
  assert(node.typed_in.addr_regs[0].known==1 && node.typed_in.addr_regs[0].struct_id==7);
  /* A pointer-only substitution fails that same law. Future compaction must
   * change the actual snapshot API, not merely the node allocator. */
  M68kRenderTypedState packet={0};packet.addr_regs[0].known=1;
  PointerControl compact={.input=&packet},snapshot=compact;
  memset(compact.input,0,sizeof(*compact.input));compact=snapshot;
  assert(!compact.input->addr_regs[0].known);
  return 0;
}
''')
    binary=tmp_path/'snapshot'
    subprocess.run(['cc','-std=c11','-fsanitize=undefined','-I',str(ROOT/'src'),str(path),'-o',str(binary)],check=True,capture_output=True,text=True)
    result=subprocess.run([str(binary)],capture_output=True,text=True)
    assert result.returncode==0,result.stderr


def test_new_stack_slot_cannot_resurrect_inactive_memory_base(tmp_path):
    """Compile the actual constructor/transfer TU, not a test reimplementation."""
    import subprocess
    from tests.restore_workflow.fixture import ROOT
    source=tmp_path/'stack-reset.c'
    source.write_text(r'''
#include "m68k_analysis_render_lookup.c"
int main(void) {
  M68kRenderTypedState state;
  memset(&state,0xa5,sizeof(state));
  typed_state_clear_all(&state);
  /* A removed/copied slot can retain a physically present stale tail even
   * under the previous counted-copy contract. A NULL source is absence. */
  state.stack_slots[0].memory_base.known=1;
  state.stack_slots[0].memory_base.pointer_table_known=1;
  M68kRenderTypedStoredValue value={0};value.known=1;value.raw_long_value_known=1;value.raw_long_value=7;
  typed_state_set_stack_slot(&state,4,0,0,&value,NULL);
  assert(state.stack_slot_count==1 && state.stack_slots[0].known);
  assert(!state.stack_slots[0].memory_base.known);
  assert(!state.stack_slots[0].memory_base.pointer_table_known);
  M68kRenderTypedMemoryBaseValue base={0};base.known=1;
  typed_state_set_stack_slot(&state,8,0,0,&value,&base);
  assert(state.stack_slot_count==2 && state.stack_slots[1].memory_base.known);
  typed_state_set_stack_slot(&state,8,0,0,&value,NULL);
  assert(!state.stack_slots[1].memory_base.known);
  return 0;
}
''')
    binary=tmp_path/'stack-reset'
    subprocess.run(['cc','-std=c11','-D_POSIX_C_SOURCE=200809L','-O1','-ffunction-sections',
        '-fdata-sections','-I',str(ROOT/'src'),str(source),'-Wl,--gc-sections','-lm','-lcrypto','-o',str(binary)],check=True,capture_output=True,text=True)
    result=subprocess.run([str(binary)],capture_output=True,text=True)
    assert result.returncode==0,result.stderr
