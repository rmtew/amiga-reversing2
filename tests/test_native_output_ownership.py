"""One shared source serializer, borrowed inputs and operation-owned output."""
import json,subprocess
from tests.restore_workflow.fixture import ROOT


def test_native_append_and_owned_outputs_are_byte_identical(tmp_path,record_property):
    source=tmp_path/'source.c';binary=tmp_path/'source'
    source.write_text(r'''
#include <assert.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include "m68k_render_ir.h"
#include "json_builder.h"
#include "util_allocation_scope.h"
int main(void) {
  M68kRenderPlan plan={0};
  M68kRenderSourceSelection selection={0};
  selection.kind=M68K_SOURCE_SELECTION_BYTES;selection.source_size=17;
  for(size_t n=0;n<8;++n) {
    JsonBuilder b={0};char *standalone=NULL,*actual=NULL;
    assert(!json_builder_create(&b));
    assert(!m68k_render_source_selection_json_alloc(&selection,&standalone));
    M68kAllocationCounts before=m68k_allocation_counts();
    size_t begin=b.size;
    assert(!m68k_render_source_selection_json_append(&b,&selection));
    assert(b.size-begin==strlen(standalone));
    actual=json_builder_build(&b);assert(actual && !strcmp(actual,standalone));
    M68kAllocationCounts after=m68k_allocation_counts();
    /* A cold operation allocates its output chunks and final FFI string,
     * not another nested builder arena and flattened source copy. */
    assert(after.enabled && after.calls-before.calls<=2);
    free(standalone);free(actual);json_builder_destroy(&b);
    assert(!json_builder_create(&b));
    assert(!m68k_render_global_definitions_json_alloc(&plan,&standalone));
    assert(!m68k_render_global_definitions_json_append(&b,&plan));
    actual=json_builder_build(&b);assert(actual && !strcmp(actual,standalone));
    free(standalone);free(actual);json_builder_destroy(&b);
    /* Partial output is never returned as a successful source generation. */
    assert(!json_builder_create(&b));assert(!json_builder_append(&b,"["));
    selection.source_size=0;
    assert(m68k_render_source_selection_json_append(&b,&selection));
    json_builder_destroy(&b);assert(!b.arena && !b.state);
    selection.source_size=17;
  }
  JsonBuilder batch={0};assert(!json_builder_create(&batch));
  M68kAllocationCounts start=m68k_allocation_counts();
  size_t output_bytes=0;
  for(size_t n=0;n<64;++n) {
    selection.source_offset=(uint32_t)n*17;
    assert(!m68k_render_source_selection_json_append(&batch,&selection));
  }
  ArenaStats stats=arena_stats(batch.arena);output_bytes=batch.size;
  size_t arena_owned=arena_owned_requested_bytes(batch.arena);
  char *joined=json_builder_build(&batch);assert(joined);
  M68kAllocationCounts end=m68k_allocation_counts();
  assert(end.calls-start.calls<64);
  JsonBuilder reference={0};assert(!json_builder_create(&reference));
  M68kAllocationCounts reference_start=m68k_allocation_counts();
  for(size_t n=0;n<64;++n) {
    char *row=NULL;selection.source_offset=(uint32_t)n*17;
    assert(!m68k_render_source_selection_json_alloc(&selection,&row));
    assert(!json_builder_append(&reference,row));free(row);
  }
  char *expected=json_builder_build(&reference);assert(expected && !strcmp(expected,joined));
  M68kAllocationCounts reference_end=m68k_allocation_counts();
  assert(end.calls-start.calls < reference_end.calls-reference_start.calls);
  assert(end.requested_bytes-start.requested_bytes < reference_end.requested_bytes-reference_start.requested_bytes);
  printf("{\"selections\":64,\"allocation_requests\":%zu,\"requested_bytes\":%zu,\"serialized_bytes\":%zu,\"output_capacity\":%zu,\"output_peak_capacity\":%zu,\"output_arena_owned_bytes\":%zu,\"output_with_flatten_owned_bytes\":%zu,\"final_flatten_copy_bytes\":%zu,\"reference_requests\":%zu,\"reference_requested_bytes\":%zu}\n",
      end.calls-start.calls,end.requested_bytes-start.requested_bytes,output_bytes,stats.current_capacity,stats.peak_capacity,
      arena_owned,arena_owned+output_bytes+1,output_bytes,reference_end.calls-reference_start.calls,reference_end.requested_bytes-reference_start.requested_bytes);
  free(expected);json_builder_destroy(&reference);
  free(joined);json_builder_destroy(&batch);
  return 0;
}
''')
    result=subprocess.run(['cc','-std=c11','-O2','-I',str(ROOT/'src'),str(source),'-L',str(ROOT/'src/build'),'-lamiga_backend',
                           '-Wl,-rpath,'+str(ROOT/'src/build'),'-o',str(binary)],capture_output=True,text=True)
    assert result.returncode==0,result.stderr
    result=subprocess.run([str(binary)],capture_output=True,text=True)
    assert result.returncode==0,result.stderr
    record_property("native_output_batch",json.loads(result.stdout))
