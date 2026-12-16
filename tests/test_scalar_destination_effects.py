"""Full-transfer destination actions and conservative incremental equivalence."""

import os
import shutil
import subprocess
from pathlib import Path

import pytest


def test_scalar_destination_construction_and_application(tmp_path):
    root = Path(__file__).resolve().parents[1]
    backend = Path(
        os.environ.get("AMIGA_TEST_BACKEND", root / "src/build/libamiga_backend.so")
    )
    cc = shutil.which("cc")
    if not cc or not backend.exists():
        pytest.skip("host compiler and native backend required")
    source = tmp_path / "effects.c"
    source.write_text(r"""
#include "m68k_analysis_render_lookup.c"
#include <assert.h>
int main(void) {
 M68kObject object;assert(!m68k_object_create(&object));
 object.platform_backend_kind=M68K_PLATFORM_BACKEND_AMIGA_HUNK;
 M68kRenderLookup lookup={0};lookup.object=&object;
 M68kAnalysisPolicy policy;m68k_analysis_policy_init_default(&policy);lookup.policy=&policy;
 policy.custom_struct_owner=policy.custom_struct_count=policy.custom_struct_capacity=1;
 policy.custom_structs=calloc(1,sizeof(*policy.custom_structs));assert(policy.custom_structs);
 M68kAnalysisCustomStruct *type=policy.custom_structs;strcpy(type->name,"Cell");type->size=16;type->field_count=1;
 strcpy(type->fields[0].name,"pointer");type->fields[0].offset=4;type->fields[0].size=4;
 type->fields[0].value_kind=M68K_ANALYSIS_STRUCT_FIELD_VALUE_TARGET_POINTER;
 uint16_t id=lookup_policy_struct_id_by_name(&policy,"Cell");assert(id!=AMIGA_OS_STRUCT_ID_NONE);
 M68kRenderTypedState *a=calloc(1,sizeof(*a)),*b=calloc(1,sizeof(*b));assert(a&&b);
 M68kRenderPlatformState pa={0},pb={0};
 M68kInstructionIR move=m68k_plain_parse_instruction_to_ir("move.w d0,4(a3)",M68K_ASM_CPU_68000,m68k_diag_sink(NULL));
 M68kTypedWriteDestination x,y;
 a->addr_regs[3].known=1;a->addr_regs[3].struct_id=id;
 a->addr_regs[3].raw_long_value_known=1;a->addr_regs[3].raw_long_value=0x1000;
 typed_write_destination(&lookup,a,&pa,0,&move,1,&x);
 assert(x.local_base && x.base_reg==3 && x.displacement==4 && x.field_start==4);
 assert(x.requires_address && x.field_create && x.field_struct==id && !x.move_lookup_reachable && !x.key_known);
 assert(x.physical.kind==TYPED_WRITE_SPANS && x.physical.lo[0]==0x1004 && x.physical.hi[0]==0x1006);
 /* Symbolic pointer provenance is not a destination action. */
 *b=*a;b->addr_regs[3].pointer_value_known=1;b->addr_regs[3].pointer_value=0x1000;
 b->addr_regs[3].array_element_count=4;b->addr_regs[3].table_origin.has_origin=1;
 typed_write_destination(&lookup,b,&pb,0,&move,1,&y);assert(!memcmp(&x,&y,sizeof(x)));
 assert(m68k_analysis_render_lookup_same_scalar_write_effect(&lookup,&move,a,b,&pa,&pb));
 /* Same physical address but changed field coordinate/creation is NOT equal. */
 b->addr_regs[3].byte_cursor=1;
 typed_write_destination(&lookup,b,&pb,0,&move,1,&y);
 assert(!memcmp(&x.physical,&y.physical,sizeof(x.physical)) && memcmp(&x,&y,sizeof(x)));
 assert(!m68k_analysis_render_lookup_same_scalar_write_effect(&lookup,&move,a,b,&pa,&pb));
 *b=*a;b->addr_regs[3].known=0;
 assert(!m68k_analysis_render_lookup_same_scalar_write_effect(&lookup,&move,a,b,&pa,&pb));
 /* Lookup identity and unknown/finite transitions remain distinct. */
 *b=*a;b->memory_base_regs[3].known=1;b->memory_base_regs[3].offset=128;
 assert(!m68k_analysis_render_lookup_same_scalar_write_effect(&lookup,&move,a,b,&pa,&pb));
 *b=*a;b->addr_regs[3].raw_long_value_known=0;
 assert(!m68k_analysis_render_lookup_same_scalar_write_effect(&lookup,&move,a,b,&pa,&pb));
 /* Exercise ordinary MOVE creation and local invalidation using the product. */
 a->data_regs[0].read_relation=1;a->data_regs[0].known=1;
 int changed=0;assert(!render_lookup_record_typed_storage_store(&lookup,a,&pa,0,&move,NULL,0,1,&changed));
 assert(a->base_slot_count==1 && a->field_slot_count==1);
 assert(a->base_slots[0].base_reg==3 && a->base_slots[0].displacement==4);
 assert(a->field_slots[0].displacement==4 && a->field_slots[0].struct_id==id);
 M68kInstructionIR neg=m68k_plain_parse_instruction_to_ir("neg.w 4(a3)",M68K_ASM_CPU_68000,m68k_diag_sink(NULL));
 *b=*a;assert(m68k_analysis_render_lookup_same_scalar_write_effect(&lookup,&neg,a,b,&pa,&pb));
 assert(!render_lookup_record_untyped_memory_writes(&lookup,a,&pa,0,&neg,0,1,&changed));
 assert(!a->base_slot_count && !a->field_slot_count);
 /* Canonical cell physical kills, disjoint preservation and UNKNOWN kill. */
 lookup.typed_storage_slots=calloc(2,sizeof(*lookup.typed_storage_slots));assert(lookup.typed_storage_slots);
 lookup.typed_storage_slot_count=2;
 lookup.typed_storage_slots[0].kind=lookup.typed_storage_slots[1].kind=M68K_RENDER_TYPED_STORAGE_ABSOLUTE;
 lookup.typed_storage_slots[0].address=0x1002;lookup.typed_storage_slots[1].address=0x2000;
 a->base_slot_count=2;
 for(unsigned n=0;n<2;n++){memset(&a->base_slots[n],0,sizeof(a->base_slots[n]));a->base_slots[n].known=1;a->base_slots[n].storage_id=n+1;}
 typed_state_apply_destination_invalidation(a,&lookup,&x,1);
 assert(a->base_slot_count==1 && a->base_slots[0].storage_id==2);
 x.physical.kind=TYPED_WRITE_UNKNOWN;typed_state_apply_destination_invalidation(a,&lookup,&x,1);
 assert(!a->base_slot_count);
 /* A hardware owner cannot change while keeping a generic hardware tag. */
 M68kInstructionIR hardware=m68k_plain_parse_instruction_to_ir("move.w d0,0(a1)",M68K_ASM_CPU_68000,m68k_diag_sink(NULL));
 memset(a,0,sizeof(*a));*b=*a;
 pa.address_hardware_base_known=pb.address_hardware_base_known=2;
 pa.address_hardware_base_id[1]=pb.address_hardware_base_id[1]=0;
 /* Explicit literal hardware stores remain supported by the same path. */
 hardware=m68k_plain_parse_instruction_to_ir("move.w d0,$dff09c.l",M68K_ASM_CPU_68000,m68k_diag_sink(NULL));
 assert(m68k_analysis_render_lookup_same_scalar_write_effect(&lookup,&hardware,a,b,&pa,&pb));
 free(lookup.typed_storage_slots);free(a);free(b);m68k_analysis_policy_destroy(&policy);m68k_object_destroy(&object);
 return 0;
}""")
    exe = tmp_path / "effects"
    built = subprocess.run(
        [
            cc,
            "-Isrc",
            "-D_POSIX_C_SOURCE=200809L",
            "-std=c11",
            "-O0",
            str(source),
            str(backend),
            f"-Wl,-rpath,{backend.parent}",
            "-o",
            str(exe),
        ],
        cwd=root,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert built.returncode == 0, built.stderr
    ran = subprocess.run([str(exe)], capture_output=True, text=True, timeout=30)
    assert ran.returncode == 0, ran.stdout + ran.stderr
