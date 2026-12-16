"""One owning result sink; typed phases keep their independent meanings."""
import json
import subprocess
from tests.restore_workflow.fixture import ROOT


def test_typed_effect_and_storage_append_share_exact_standalone_serializer(tmp_path,record_property):
    source=tmp_path/'result.c';binary=tmp_path/'result'
    source.write_text(r'''
#include <assert.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include "m68k_render_lookup_internal.h"
#include "json_builder.h"
#include "util_allocation_scope.h"
int main(void){
  M68kRegionEffects effects={.start=0,.end=1000};
  for(unsigned i=0;i<4;i++){
    M68kRegionEffect e={.site=i,.domain=i+1,.state=i,.operation=M68K_REGION_EFFECT_WRITE,.width=4};
    assert(!m68k_region_effects_record(&effects,&e));
  }
  M68kRegionEffect saved[4];memcpy(saved,effects.rows,sizeof(saved));
  char *reference=NULL,*actual=NULL;JsonBuilder result={0};
  assert(!m68k_region_effects_export(&effects,&reference));
  assert(!json_builder_create(&result));assert(!json_builder_append(&result,"["));
  M68kAllocationCounts before=m68k_allocation_counts();
  assert(!m68k_region_effects_json_append(&result,&effects));
  M68kAllocationCounts after=m68k_allocation_counts();
  assert(after.enabled && after.calls==before.calls);
  assert(!memcmp(saved,effects.rows,sizeof(saved)));
  assert(!json_builder_append(&result,"]"));actual=json_builder_build(&result);
  assert(actual && strlen(actual)==strlen(reference)+2 && !memcmp(actual+1,reference,strlen(reference)));
  free(reference);free(actual);json_builder_destroy(&result);
  M68kAnalysisPolicy policy={0};M68kRegionStorage storage={0};
  for(unsigned unknown=0;unknown<2;unknown++){
    storage.unknown_effect=unknown;
    assert(!m68k_region_storage_export(&storage,&policy,&reference));
    assert(!json_builder_create(&result));assert(!json_builder_append(&result,"["));
    before=m68k_allocation_counts();assert(!m68k_region_storage_json_append(&result,&storage,&policy));
    after=m68k_allocation_counts();assert(after.calls==before.calls);
    actual=json_builder_build(&result);assert(actual && !strcmp(actual+1,reference));
    free(reference);free(actual);json_builder_destroy(&result);
  }
  /* A late reserve failure produces no detached result; the complete owning
   * operation is discarded. Reusing accepted input after refusal is valid. */
  for(unsigned i=4;i<100;i++){
    M68kRegionEffect e={.site=i,.domain=1,.state=1,.width=4};
    assert(!m68k_region_effects_record(&effects,&e));
  }
  assert(!json_builder_create(&result));m68k_allocation_fail_after(1);
  assert(m68k_region_effects_json_append(&result,&effects));
  m68k_allocation_fail_after(0);m68k_allocation_clear_failure();json_builder_destroy(&result);
  assert(!m68k_region_effects_export(&effects,&reference));assert(reference);free(reference);
  m68k_region_effects_destroy(&effects);
  puts("{\"shared_serializer\":true,\"unknown_preserved\":true,\"late_failure_discard\":true}");
}
''')
    built=subprocess.run(['cc','-std=c11','-O2','-I',str(ROOT/'src'),str(source),'-L',str(ROOT/'src/build'),
        '-lamiga_backend','-Wl,-rpath,'+str(ROOT/'src/build'),'-o',str(binary)],capture_output=True,text=True)
    assert built.returncode==0,built.stderr
    ran=subprocess.run([str(binary)],capture_output=True,text=True)
    assert ran.returncode==0,ran.stderr
    record_property('native_result_append',json.loads(ran.stdout))
