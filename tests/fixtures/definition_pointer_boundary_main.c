/* Optional real-Main regression fixture for the review-only pointer boundary.
 * It accepts the private authenticated Main and canonical JSON containing only the retained custom_structs
 * pinned in definition-pointer-boundary-review.json. Produce that JSON with
 * definition_checkpoint.canonical({"custom_structs": checkpoint["policy"]["custom_structs"]}). It is not a state writer,
 * original-media admission, whole-Main oracle, or release verifier.
 * Optional fixture modes: physical-voice3 supplies only the physical A3 root
 * as an explicit test premise; memory-claim additionally requests an unsupported
 * known-memory entry domain and must refuse before visiting instructions.
 * Neither mode supplies an observed cell value or asserts a live bank epoch.
 */
#include "m68k_render_lookup_internal.h"
#include "platform_file_lib.h"
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <string.h>
#include <openssl/sha.h>
static const char *carried_a3;
static int physical_voice3,memory_claim,unexpected_a2;
static M68kRoutineRegisterInput input={.address_register=3,.struct_name="Audio2",.alias_of=-1};
static int provide(void *u,uint32_t s,uint32_t o,M68kRoutineInputDefinition *out) {
 if(s || (o!=0x57baa && o!=0x57ca4))return 0;
 if(o==0x57ca4 && !carried_a3)return 0;
 input.struct_name=o==0x57ca4 ? carried_a3 : "Audio2";
 input.has_source_origin=physical_voice3 && o==0x57baa;
 input.source_section=0;input.source_offset=0x57a5e;
 *out=(M68kRoutineInputDefinition){"accepted-AudioUpdateVoice-A3",&input,1,memory_claim ? 0 : 1,1,1};return 1;
}
static int record(void *u,const M68kRoutineDependency *d) {
 if(d->kind==M68K_ROUTINE_EXIT_REGISTER && d->register_index==2 && d->result_name)unexpected_a2=1;
 if(d->kind==M68K_ROUTINE_EXIT_REGISTER && d->register_index==3)carried_a3=d->result_name;
 if(d->kind==M68K_ROUTINE_POINTER_FIELD) printf("pointer consumer=%x base=A%u field=%s+%d width=%u field_size=%u result=%s\n",d->consumer,d->base_register,d->name?d->name:"unknown",d->displacement,d->width,d->field_size,d->result_name?d->result_name:"unknown");
 if(d->kind==M68K_ROUTINE_EXIT_REGISTER && (d->register_index==2 || d->register_index==3))
  printf("exit consumer=%x target=%x A%u=%s\n",d->consumer,d->target,d->register_index,d->result_name?d->result_name:"unknown");
 return 0;
}
static double now(void){struct timespec t;clock_gettime(CLOCK_MONOTONIC,&t);return t.tv_sec+t.tv_nsec*1e-9;}
int main(int argc,char **argv){
 if(argc!=3 && argc!=4)return 2;
 if(argc==4) {
  if(!strcmp(argv[3],"physical-voice3"))physical_voice3=1;
  else if(!strcmp(argv[3],"memory-claim"))physical_voice3=memory_claim=1;
  else return 2;
 }
 double began=now();size_t size=489472;unsigned char *raw=malloc(size);FILE *f=fopen(argv[1],"rb");
 if(!f || fread(raw,1,size,f)!=size || fgetc(f)!=EOF)return 3;fclose(f);
 unsigned char digest[32];char hash[65];SHA256(raw,size,digest);
 for(size_t n=0;n<32;++n)sprintf(hash+2*n,"%02x",digest[n]);
 if(strcmp(hash,"85e2684b03badc7308e7eaa059b7c717441808798f55b4642e1d8b1895914c9b"))return 10;
 f=fopen(argv[2],"rb");if(!f)return 11;
 if(fseek(f,0,SEEK_END))return 11;long length=ftell(f);
 if(length<=0 || length>16*1024*1024 || fseek(f,0,SEEK_SET))return 11;
 unsigned char *metadata=malloc((size_t)length);if(!metadata || fread(metadata,1,(size_t)length,f)!=(size_t)length)return 11;
 fclose(f);SHA256(metadata,(size_t)length,digest);free(metadata);
 for(size_t n=0;n<32;++n)sprintf(hash+2*n,"%02x",digest[n]);
 if(strcmp(hash,"2a9a1e3d2ad5cb5aa12de1b2089e8721de19f6ea7e252aee66f02292c91c5210"))return 11;
 M68kAnalysisPolicy *p=malloc(sizeof(*p));m68k_analysis_policy_init_default(p);
 if(platform_file_analysis_policy_load_target_metadata_for_platform(p,argv[2],"amiga-raw",m68k_diag_sink(NULL)))return 4;
 p->register_seed_count=0;
 M68kObject o;M68kSection s={0};M68kDecodeIR decode;M68kFactIR facts;M68kRenderLookup lookup={0};
 m68k_object_create(&o);o.platform_backend_kind=M68K_PLATFORM_BACKEND_AMIGA_HUNK;s.kind=M68K_SECTION_CODE;s.data=raw;s.size=s.data_size=size;m68k_object_add_section(&o,&s);
 m68k_decode_ir_init(&decode);m68k_fact_ir_init(&facts);m68k_decode_ir_build_object_sections(&decode,&o,m68k_diag_sink(NULL));
 uint8_t *mask=calloc(size,1),*accepted[]={mask};
 unsigned points[]={0x57baa,0x57bae,0x57bb0,0x57bb2,0x57bb6,0x57bba,0x57bbc,0x57bc0,0x57bc4,0x57bc8,0x57bcc,0x57bd0,0x57bd2,0x57bd6,0x57bd8,0x57bdc,0x57be0,0x57be4,0x57be6,0x57bea,0x57bec,0x57bf0,0x57bf4,0x57bf8,0x57bfc,0x57c00,0x57c04,0x57ca4,0x57ca8,0x57caa,0x57cae,0x57cb2,0x57cb6,0x57cba,0x57cbe,0x57cc0,0x57cc4,0x57cc8,0x57ccc,0x57cce,0x57cd2,0x57cd4,0x57cd8,0x57cdc};
 for(size_t n=0;n<sizeof(points)/sizeof(*points);++n){if(m68k_decode_ir_ensure_candidate_at(&decode,0,points[n],M68K_ASM_CPU_68000,NULL,m68k_diag_sink(NULL)))return 5;mask[points[n]]=1;}
 if(physical_voice3) {
  /* Source-coordinate mapping checked against the pinned Main contract. This
   * is not a mutable-memory-content fact or a current loaded-bank claim. */
  M68kFact map={0};map.kind=M68K_FACT_RUNTIME_ADDRESS_RANGE;
  map.confidence=M68K_FACT_CONFIDENCE_REQUIRED;map.size=(uint32_t)size;
  map.has_runtime_address=1;map.runtime_kind=M68K_FACT_RUNTIME_RANGE_KIND_POLICY;
  map.runtime_address=0x800;if(m68k_fact_ir_append(&facts,&map))return 6;
 }
 if(m68k_render_lookup_build(&lookup,&o,&decode,&facts,p,accepted,NULL,0))return 6;
 double prepared=now();unsigned exits[]={0x57bc0};M68kRoutineInputs inputs={.provide=provide,.record=record,.exit_targets=exits,.exit_target_count=1};M68kRoutineSolveReport report;
 int rc=m68k_analysis_render_lookup_solve_source_region(&lookup,&decode,accepted,0x57baa,0x57bc0,&inputs,&report);
 printf("rc=%d reason=%s nodes=%zu visits=%zu prepared_seconds=%.9f solve_seconds=%.9f\n",rc,report.reason,report.nodes,report.visits,prepared-began,now()-prepared);
 for(size_t n=0;n<lookup.typed_access_count;++n)printf("binding %x %s\n",lookup.typed_accesses[n].offset,lookup.typed_accesses[n].field_expr);

 if(memory_claim) {
  printf("known-memory-provider refused=%d visits=%zu failed=%u\n",rc,report.visits,inputs.failed);
  if(!rc || report.visits || !inputs.failed)return 12;
  rc=0;goto done;
 }
 if(rc || unexpected_a2)return rc ? rc : 13;
 inputs.exit_target_count=0;double handoff=now();
 rc=m68k_analysis_render_lookup_solve_routine(&lookup,&decode,accepted,0x57ca4,0x57cde,&inputs,&report);
 printf("callee rc=%d nodes=%zu visits=%zu solve_seconds=%.9f\n",rc,report.nodes,report.visits,now()-handoff);
 size_t found=0;M68kRenderTypedAccess expected[32];
 for(size_t n=0;n<lookup.typed_access_count;++n)if(lookup.typed_accesses[n].offset>=0x57ca4 && lookup.typed_accesses[n].offset<0x57cde){
  expected[found++]=lookup.typed_accesses[n];printf("callee binding %x %s\n",lookup.typed_accesses[n].offset,lookup.typed_accesses[n].field_expr);
 }
 M68kRenderLookup clean={0};uint8_t *code0=calloc(size,1),*code[]={code0};memset(code0+0x57ca4,1,0x3a);
 p->register_seed_count=1;M68kAnalysisRegisterSeed *seed=&p->register_seeds[0];memset(seed,0,sizeof(*seed));
 seed->kind=M68K_ANALYSIS_REGISTER_SEED_STRUCT_PTR;seed->has_entry_offset=1;seed->entry_offset=0x57ca4;
 seed->reg_kind=M68K_ANALYSIS_REGISTER_ADDRESS;seed->reg_index=3;strcpy(seed->type_name,"Audio2");
 double reference=now();
 if(m68k_render_lookup_build(&clean,&o,&decode,&facts,p,accepted,NULL,0) ||
    m68k_analysis_render_lookup_run_platform_passes(&clean,&decode,accepted,code,NULL))return 7;
 size_t matched=0;int equal=1;
 for(size_t n=0;n<clean.typed_access_count;++n)if(clean.typed_accesses[n].offset>=0x57ca4 && clean.typed_accesses[n].offset<0x57cde){
  if(matched>=found || memcmp(&expected[matched],&clean.typed_accesses[n],sizeof(*expected)))equal=0;++matched;
 }
 equal=equal && matched==found;printf("clean regional fields=%zu equal=%d seconds=%.9f\n",matched,equal,now()-reference);
 m68k_render_lookup_destroy(&clean);free(code0);if(!equal)return 8;
 double refusal=now();int refused=m68k_analysis_render_lookup_solve_routine(&lookup,&decode,accepted,0x57baa,0x57c06,&inputs,&report);
 printf("whole-caller refusal rc=%d reason=%s visits=%zu seconds=%.9f\n",refused,report.reason,report.visits,now()-refusal);
 if(refused!=1 || report.visits)return 9;

done:
 m68k_render_lookup_destroy(&lookup);m68k_analysis_policy_destroy(p);free(p);m68k_fact_ir_destroy(&facts);m68k_decode_ir_destroy(&decode);m68k_object_destroy(&o);free(mask);free(raw);return rc;
}
