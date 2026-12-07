/* Linux acceptance interposer: an ordinary source consumer must never reach
 * either analysis constructor. This only refuses paths; it changes no source
 * or emitter decisions. Built privately by the acceptance harness. */
#include <stdio.h>
#include <stdlib.h>
static void forbidden_analysis(void) {
  fputs("forbidden analysis constructor reached by source consumer\n", stderr);
  abort();
}
int m68k_facts_v2_definition_plan_with_selection_sink_alloc(void) {
  forbidden_analysis(); return -1;
}
int m68k_facts_v2_render_asm_source_plan_analysis_profile_evidence_alloc(void) {
  forbidden_analysis(); return -1;
}
