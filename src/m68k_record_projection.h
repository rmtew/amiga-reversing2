#ifndef M68K_RECORD_PROJECTION_H
#define M68K_RECORD_PROJECTION_H
#include "m68k_ir.h"
/* Explicit pre-resolution input. This is a projection query, not a certificate
 * that its producer/control/alias dependency closure has been established. */
typedef struct M68kRecordProjectionResult {
  int16_t field_displacement, array_addend;
  uint8_t span_known, resolved;
  int16_t field_offset;
  uint16_t field_size;
  char root_struct_name[64], owner_struct_name[64], field_name[64];
  char field_expression[M68K_IR_SYMBOL_NAME_SIZE];
} M68kRecordProjectionResult;
void m68k_record_projection_normalize(const M68kRecordProjectionInput *, M68kRecordProjectionResult *);
int m68k_record_projection_resolve(const M68kAnalysisPolicy *, const char *,
  const M68kRecordProjectionInput *, M68kRecordProjectionResult *);
#endif
