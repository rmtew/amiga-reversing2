"""Snapshot capacity is live output, not the working packet's maximum size."""
import subprocess
from tests.restore_workflow.fixture import ROOT


def compile_run(tmp_path,source):
    path=tmp_path/'snapshot.c';path.write_text(source);binary=tmp_path/'snapshot'
    subprocess.run(['cc','-std=c11','-O2','-fsanitize=undefined','-I',str(ROOT/'src'),'-I',str(ROOT/'tests/fixtures/native_snapshot'),str(path),'-o',str(binary)],
        check=True,capture_output=True,text=True)
    result=subprocess.run([str(binary)],capture_output=True,text=True)
    return result


def test_existing_by_value_snapshot_has_unrelated_cell_capacity(tmp_path):
    result=compile_run(tmp_path,r'''
#include <assert.h>
#include "flow_snapshot_candidate.h"
int main(void){
  M68kRenderTypedFlowNode node={0};M68kFlowSnapshot s={0};
  assert(!flow_snapshot_capture(&s,&node,1,NULL,1));
  size_t live=sizeof(node)-2*sizeof(M68kRenderTypedState)+
    typed_state_live_bytes(&node.typed_in)+typed_state_live_bytes(&node.typed_out);
  assert(s.capacity==sizeof(M68kFlowSnapshotEntry)+sizeof(M68kFlowSnapshotCounts)+live);
  assert(s.write_bytes==sizeof(M68kFlowSnapshotCounts)+live && s.allocations==1);
  assert(s.capacity<sizeof(node));flow_snapshot_destroy(&s);
}
''')
    assert result.returncode==0,result.stderr


def test_snapshot_saturation_nested_restore_and_identity(tmp_path):
    result=compile_run(tmp_path,r'''
#include <assert.h>
#include <stdio.h>
#include "flow_snapshot_candidate.h"
int main(void) {
  static M68kDecodeCandidate candidates[3];
  const size_t counts[]={0,1,8,31,32};
  for(size_t a=0;a<5;++a) for(size_t b=0;b<5;++b) for(size_t c=0;c<5;++c) {
    M68kRenderTypedFlowNode nodes[3]={{0}},scratch,expected;
    for(size_t n=0;n<3;++n) {
      nodes[n].candidate=candidates+n;nodes[n].typed_in.source_snapshot_entry=3;
      nodes[n].typed_in.stack_slot_count=nodes[n].typed_out.stack_slot_count=counts[a];
      nodes[n].typed_in.base_slot_count=nodes[n].typed_out.base_slot_count=counts[b];
      nodes[n].typed_in.field_slot_count=nodes[n].typed_out.field_slot_count=counts[c];
      nodes[n].typed_in.addr_regs[0].struct_id=(uint16_t)(n+3);
      nodes[n].typed_out.addr_regs[0].struct_id=(uint16_t)(n+7);
      nodes[n].has_in=nodes[n].has_out=1;
      /* Inactive tails must not become required zero bytes on restore. */
      if(counts[a]<32) memset(nodes[n].typed_in.stack_slots+counts[a],0xa5,(32-counts[a])*sizeof(nodes[n].typed_in.stack_slots[0]));
    }
    M68kFlowSnapshot outer={0},inner={0};size_t selection[]={2,0};
    assert(!flow_snapshot_capture(&outer,nodes,3,selection,2));
    assert(outer.allocations==1 && outer.count==2);
    assert(!flow_snapshot_view(&outer,nodes,1,&scratch)); /* Absent, never an empty value. */
    size_t live=flow_snapshot_node_size(nodes);
    assert(outer.size==2*(sizeof(M68kFlowSnapshotEntry)+live+(live==sizeof(nodes[0])?0:sizeof(M68kFlowSnapshotCounts))));
    const M68kRenderTypedFlowNode *v=flow_snapshot_view(&outer,nodes,0,&scratch);
    assert(v && v->typed_in.addr_regs[0].struct_id==3);
    if(a==4 && b==4 && c==4) assert(v!=&scratch && outer.restore_bytes==0);
    else assert(v==&scratch && outer.restore_bytes>0);
    expected=nodes[0];nodes[0].typed_in.addr_regs[0].struct_id=25;
    assert(!flow_snapshot_capture(&inner,nodes,3,NULL,1));
    nodes[0].typed_in.addr_regs[0].struct_id=99;
    assert(!flow_snapshot_restore(&inner,nodes));assert(nodes[0].typed_in.addr_regs[0].struct_id==25);
    assert(!flow_snapshot_restore(&outer,nodes));assert(nodes[0].typed_in.addr_regs[0].struct_id==3);
    assert(typed_state_first_changed_byte(&expected.typed_in,&nodes[0].typed_in)==sizeof(M68kRenderTypedState));
    assert(nodes[1].typed_in.addr_regs[0].struct_id==4); /* Not selected. */
    nodes[2].candidate=candidates+1;nodes[0].typed_in.addr_regs[0].struct_id=66;
    assert(flow_snapshot_restore(&outer,nodes));assert(nodes[0].typed_in.addr_regs[0].struct_id==66);
    nodes[2].candidate=candidates+2;
    assert(!flow_snapshot_view(&outer,&expected,0,&scratch));
    size_t duplicate[]={0,0};assert(flow_snapshot_capture(&inner,nodes,3,duplicate,2));assert(!inner.count);
    nodes[0].typed_in.stack_slot_count=33;assert(flow_snapshot_capture(&inner,nodes,3,NULL,1));assert(!inner.count);
    flow_snapshot_destroy(&inner);flow_snapshot_destroy(&outer);
  }
  return 0;
}
''')
    assert result.returncode==0,result.stderr


def test_primary_node_capacity_remains_an_explicit_gate(tmp_path):
    result=compile_run(tmp_path,r'''
#include <assert.h>
#include "flow_snapshot_candidate.h"
int main(void){
  M68kRenderTypedFlowNode node={0};
  size_t live=flow_snapshot_node_size(&node);
  assert(sizeof(node)<=live+sizeof(M68kFlowSnapshotCounts));
}
''')
    assert result.returncode==0,result.stderr


def test_batch_is_not_bounded_mutable_primary_graph(tmp_path):
    result=compile_run(tmp_path,r'''
#include <assert.h>
#include "flow_snapshot_candidate.h"
int main(void) {
  M68kRenderTypedFlowNode *nodes=calloc(64,sizeof(*nodes));M68kFlowSnapshot s={0};
  assert(nodes && !flow_snapshot_capture(&s,nodes,64,NULL,1));
  size_t one=s.write_bytes;s.write_bytes=0;
  nodes[0].typed_in.addr_regs[0].struct_id=1;
  assert(!flow_snapshot_capture(&s,nodes,64,NULL,64));
  assert(s.write_bytes==one); /* Only one value changed; a whole batch is not a mutable store. */
  flow_snapshot_destroy(&s);free(nodes);
}
''')
    assert result.returncode==0,result.stderr



def test_dense_candidate_cost_is_not_a_primary_layout_win(tmp_path,record_property):
    import hashlib,json,statistics
    source=ROOT/'tests/fixtures/native_snapshot/flow_snapshot_cost.c'
    binary=tmp_path/'cost'
    subprocess.run(['cc','-std=c11','-D_POSIX_C_SOURCE=200809L','-DM68K_TRACK_ALLOCATIONS',
        '-include',str(ROOT/'src/util_allocation_scope.h'),'-O2','-ffunction-sections','-fdata-sections',
        '-I',str(ROOT/'src'),str(source),'-L'+str(ROOT/'src/build'),'-lamiga_backend',
        '-Wl,-rpath,'+str(ROOT/'src/build'),'-Wl,--gc-sections','-lm','-lcrypto','-o',str(binary)],
        check=True,capture_output=True,text=True)
    process=subprocess.run([str(binary)],capture_output=True,text=True,check=True)
    rows=[]
    keys=('cells','compact','trial','cpu_seconds','wall_seconds','payload_copy_bytes','retained_capacity_bytes',
        'retained_allocation_calls','directory_bytes_moved','identity_bytes_copied','steady_native_allocations','steady_native_requested_bytes')
    for line in process.stdout.splitlines():
        values=line.split();assert len(values)==len(keys)
        rows.append({key:float(value) if key.endswith('_seconds') else int(value) for key,value in zip(keys,values,strict=True)})
    record_property('candidate_cost',{'samples':rows,'engine_sha256':hashlib.sha256((ROOT/'src/build/libamiga_backend.so').read_bytes()).hexdigest(),
        'scope':'Actual native typed join and stack-value transfer constructor; retained snapshot kernel, not whole Restore latency. Payload copy bytes exclude directory/identity copies shown separately and binary-search probes. Loss is a lower bound, not a whole-work win.'})
    for row in rows:assert row['steady_native_allocations']==row['steady_native_requested_bytes']==0
    old=next(r for r in rows if r['cells']==31 and not r['compact'])
    new=next(r for r in rows if r['cells']==31 and r['compact'])
    assert new['payload_copy_bytes']>old['payload_copy_bytes'],'counterexample stopped exercising near-saturated decode/copy work'
    assert new['retained_capacity_bytes']<old['retained_capacity_bytes']
    # A small capacity saving must not be mislabeled a shared-value improvement.
    assert all(r['retained_allocation_calls']==1 for r in rows)


def test_actual_join_and_effects_expose_live_value_boundary(tmp_path,record_property):
    """Reject compact storage hidden behind dense semantic adapters.

    The executable includes the actual native semantic implementation. The
    live-value container is test-only; it grants no region/save permission.
    """
    import json
    binary=tmp_path/'live-value-boundary'
    command=['cc','-std=c11','-O1','-ffunction-sections','-fdata-sections','-fsanitize=undefined',
             '-DM68K_TRACK_ALLOCATIONS','-include',str(ROOT/'src/util_allocation_scope.h'),
             '-I',str(ROOT/'src'),str(ROOT/'tests/fixtures/native_snapshot/live_value_boundary.c'),
             '-L',str(ROOT/'src/build'),'-lamiga_backend','-lm','-lcrypto',
             '-Wl,--gc-sections','-Wl,-rpath,'+str(ROOT/'src/build'),'-o',str(binary)]
    compiled=subprocess.run(command,cwd=ROOT,capture_output=True,text=True)
    assert compiled.returncode==0,compiled.stderr
    result=subprocess.run([str(binary)],capture_output=True,text=True)
    assert result.returncode==0,result.stderr
    rows=[json.loads(line) for line in result.stdout.splitlines()]
    assert len(rows)==20 and all(r['semantic_parity'] for r in rows)
    assert all(not r['direct_join_supported'] for r in rows)
    assert all(r['compact_boundary_moved_bytes']>r['dense_moved_bytes'] for r in rows)
    assert all(r['compact_four_states_owned']+r['compatibility_scratch_owned']>r['dense_four_states_owned']
               for r in rows if r['cells_per_domain']==32)
    record_property('live_value_boundary',{'rows':rows,
        'candidate_verdict':'REJECT legacy expanded live-value codec; primary mutation uses direct shared values',
        'scope':'actual typed join/opaque memory+escape operator, not full instruction/solver or normal save qualification'})


def test_direct_join_read_spans_and_owned_snapshot_contract(tmp_path,record_property):
    import json,re
    source=subprocess.check_output(['git','show','9d29723a:src/m68k_analysis_render_lookup.c'],cwd=ROOT,text=True)
    names=['typed_base_slot_sets_equal','typed_field_slot_sets_equal','typed_state_equal',
           'typed_state_merge_stack_slots','typed_state_merge_base_slots','typed_state_merge_field_slots','typed_state_merge_into']
    alias=subprocess.check_output(['git','show','9d29723a:src/m68k_register_value_alias.inc'],cwd=ROOT,text=True)
    def function(text,name):
        start=text.rfind('\nstatic ',0,text.index(name+'('))+1
        begin=text.index('{',text.index(name+'(',start));level=1;end=begin+1
        while level:
            level+=(text[end]=='{')-(text[end]=='}');end+=1
        return text[start:end]
    frozen='\n'.join([function(alias,'typed_register_alias_meet')]+[function(source,n) for n in names])
    for name in ['typed_register_alias_meet']+names:
        frozen=re.sub(r'\b'+name+r'\b','baseline_'+name,frozen)
    (tmp_path/'frozen_state_kernels.inc').write_text(frozen)
    binary=tmp_path/'direct-state-views'
    command=['cc','-std=c11','-O1','-ffunction-sections','-fdata-sections','-fsanitize=undefined',
             '-DM68K_TRACK_ALLOCATIONS','-include',str(ROOT/'src/util_allocation_scope.h'),
             '-I',str(ROOT/'src'),'-I',str(tmp_path),
             str(ROOT/'tests/fixtures/native_snapshot/direct_state_views.c'),'-L',str(ROOT/'src/build'),
             '-lamiga_backend','-lm','-lcrypto','-Wl,--gc-sections',
             '-Wl,-rpath,'+str(ROOT/'src/build'),'-o',str(binary)]
    result=subprocess.run(command,cwd=ROOT,capture_output=True,text=True)
    assert result.returncode==0,result.stderr
    result=subprocess.run([str(binary)],capture_output=True,text=True)
    assert result.returncode==0,result.stderr
    rows=[json.loads(line) for line in result.stdout.splitlines()]
    assert len(rows)==20 and all(r['direct_parity'] and r['dense_packet_copy_bytes']==0 for r in rows)
    assert all(r['failed_reserve_requests']==1 for r in rows if r['cells_per_domain']<32)
    record_property('direct_state_views',{'rows':rows,'oracle_commit':'9d29723a',
        'scope':'actual shared join/equality; original capacity ceiling is independently asserted below'})
    # Same v35 values and complete four-copy workflow, including commit and
    # retained restore; neither the initial imports nor control bytes disappear.
    baseline=json.loads((ROOT/'docs/validation/restore-live-value-boundary-v35.json').read_text())['discriminator']['observations']['rows']
    for row in rows:
        old=next(r for r in baseline if all(r[k]==row[k] for k in ('cells_per_domain','unknown_memory','unknown_escape')))
        assert row['operation_moved_bytes']==old['dense_moved_bytes']
        assert row['owned_requested_peak_bytes']+row['owner_control_bytes']<=old['dense_four_states_owned']+row['owner_control_bytes']
        assert row['successful_allocation_requested_bytes']==row['owned_requested_live_bytes']
        assert row['allocation_requests']-row['failed_reserve_requests']==4
        assert row['all_allocation_requested_bytes']>=row['successful_allocation_requested_bytes']

    record_property('direct_state_views',{'rows':rows,'oracle_commit':'9d29723a',
        'scope':'join/equality/owned-state seam only, no ordinary-save or latency credit'})


def test_real_transfer_entry_and_effect_share_direct_edit_contract(tmp_path):
    """Compile the existing semantic symbols, not another solver or adapter.

    A direct join alone cannot adopt normal flow: entry construction, transfer
    and unknown-memory effect mutation must accept the same direct edit lease.
    Storage bindings and fallible setters distinguish this contract from the old Dense* signature; the actual producers have one shared primary value.
    """
    source=tmp_path/'connected-state-contract.c'
    source.write_text(r'''
#include "m68k_analysis_render_lookup.c"
typedef int (*DirectEntry)(const M68kRenderLookup *, const M68kDecodeSectionIR *,
  const M68kRenderTypedFlowNode *, const M68kRenderTypedState *, M68kRenderTypedState *, M68kRenderPlatformState *);
typedef int (*DirectTransfer)(M68kRenderLookup *, const M68kDecodeIR *, uint8_t **,
  const M68kDecodeSectionIR *, const M68kRenderTypedFlowNode *, const M68kRenderTypedState *, int, int,
  M68kRenderTypedState *, M68kRenderPlatformState *, int *, M68kRenderTypedState *);
typedef int (*DirectEffects)(M68kRenderLookup *, M68kRenderTypedState *,
  uint32_t,uint32_t,uint32_t,uint32_t,const M68kAnalysisFunctionSummary *,int);
_Static_assert(_Generic(&((M68kRenderTypedState *)0)->stack_slots,M68kRenderTypedStackSlot **:1,default:0),
  "primary mutation still owns fixed array storage");
_Static_assert(_Generic(&typed_state_set_memory_cell,int (*)(M68kRenderTypedState *,uint32_t,const M68kRenderTypedStoredValue *):1,default:0),
  "cell mutation cannot distinguish failed reservation from saturation");
_Static_assert(_Generic(&typed_flow_instruction_input,DirectEntry:1,default:0),
  "normal entry lacks the fallible primary-value contract");
_Static_assert(_Generic(&typed_flow_process_node_impl,DirectTransfer:1,default:0),
  "normal transfer lacks the shared primary-value contract");
_Static_assert(_Generic(&typed_region_apply_call_memory,DirectEffects:1,default:0),
  "opaque effect operator lacks the shared primary-value contract");
''')
    result=subprocess.run(['cc','-std=c11','-fsyntax-only','-DM68K_TRACK_ALLOCATIONS',
        '-include',str(ROOT/'src/util_allocation_scope.h'),'-I',str(ROOT/'src'),str(source)],
        cwd=ROOT,capture_output=True,text=True)
    assert result.returncode==0,result.stderr


def test_shared_primary_mutation_faults_and_actual_transfer(tmp_path,record_property):
    import json
    from amiga_reversing.disasm.c_backend import assemble_platform_source_text_with_c_backend
    data,_=assemble_platform_source_text_with_c_backend('amiga-raw',
        ' section code,code\n moveq #7,d0\n move.l d0,-(sp)\n move.l (sp)+,d1\n bsr.w callee\n rts\ncallee: rts\n',project_root=ROOT)
    original=tmp_path/'transfer.bin';original.write_bytes(data)
    binary=tmp_path/'mutation-contract'
    command=['cc','-std=c11','-O1','-ffunction-sections','-fdata-sections','-fsanitize=undefined',
        '-DM68K_TRACK_ALLOCATIONS','-include',str(ROOT/'src/util_allocation_scope.h'),'-I',str(ROOT/'src'),
        str(ROOT/'tests/fixtures/native_snapshot/mutation_contract.c'),'-L',str(ROOT/'src/build'),
        '-lamiga_backend','-lm','-lcrypto','-Wl,--gc-sections','-Wl,-rpath,'+str(ROOT/'src/build'),'-o',str(binary)]
    build=subprocess.run(command,cwd=ROOT,capture_output=True,text=True)
    assert build.returncode==0,build.stderr
    run=subprocess.run([str(binary),str(original)],capture_output=True,text=True)
    assert run.returncode==0,run.stderr
    values=[json.loads(line) for line in run.stdout.splitlines()]
    rows=[r for r in values if not r.get('controls')]
    controls=[r for r in values if r.get('controls')]
    assert len(rows)==20 and all(r['parity'] and not r['fixed_expansion_copies'] for r in rows)
    assert len(controls)==1 and controls[0]['full_call_runs']==2 and controls[0]['full_call_completed']==1
    assert controls[0]['scratch_failed_draft'] and controls[0]['live_after_release']==0
    record_property('primary_mutation_contract',{'rows':rows,'controls':controls[0],
        'scope':'actual entry, decoded transfer/effects, declared-frame output lifetime, frozen SCC/loop/routing storage and fault discard; FaultAllocator owns only direct value blocks. Slot density arenas are measured separately; normal raw/disk adoption is a distinct gate.'})


def test_retained_region_scc_cases_keep_clean_semantics(tmp_path,record_property):
    """Run the existing native region/SCC assertions, not another solver model."""
    import hashlib
    source=ROOT/'tests/fixtures/native_snapshot/region_scc_lifetime.c'
    binary=tmp_path/'region-scc-lifetime'
    args=['cc','-std=c11','-D_POSIX_C_SOURCE=200809L','-O0','-ffunction-sections','-fdata-sections',
          '-DM68K_TRACK_ALLOCATIONS','-include',str(ROOT/'src/util_allocation_scope.h'),
          '-I',str(ROOT/'src'),str(source),str(ROOT/'src/m68k_c_unit_test.c'),
          '-L',str(ROOT/'src/build'),'-lamiga_backend','-Wl,--gc-sections',
          '-Wl,-rpath,'+str(ROOT/'src/build'),'-lm','-lcrypto','-o',str(binary)]
    build=subprocess.run(args,cwd=ROOT,capture_output=True,text=True)
    assert build.returncode==0,build.stderr
    run=subprocess.run([str(binary)],capture_output=True,text=True)
    assert run.returncode==0,run.stdout+run.stderr
    assert run.stdout.splitlines()==[f'region_case {mode} 0' for mode in range(18)]
    record_property('retained_region_scc',{'cases':18,'engine_sha256':hashlib.sha256((ROOT/'src/build/libamiga_backend.so').read_bytes()).hexdigest(),
        'scope':'Existing test_typed_region_case assertions: add/retract/upstream, direct calls, changed/unknown memory/control, cycle withdrawal, shared store effect guard and clean native source. Functional control, not normal workflow or latency qualification.'})
