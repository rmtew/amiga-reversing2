#include "m68k_record_projection.h"
#include <limits.h>
#include <string.h>

void m68k_record_projection_normalize(const M68kRecordProjectionInput *input,
    M68kRecordProjectionResult *out) {
  if (!out) return;
  memset(out, 0, sizeof(*out));
  if (!input || input->effective_displacement < INT16_MIN || input->effective_displacement > INT16_MAX) return;
  out->span_known = input->span_known;
  out->field_displacement = (int16_t)input->effective_displacement;
  if (input->array_count && input->struct_size) {
    int64_t offset = (int64_t)input->array_index * input->struct_size + input->effective_displacement;
    if (offset < 0 || (uint64_t)offset >= (uint64_t)input->array_count * input->struct_size) {
      out->span_known = 0;
      return;
    }
    out->array_addend = (int16_t)((int32_t)((uint64_t)offset / input->struct_size) - input->array_index);
    out->field_displacement = (int16_t)((uint64_t)offset % input->struct_size);
    if (out->array_addend && input->memory_access && input->enforce_row_footprint &&
        input->access_width > input->struct_size - (uint32_t)out->field_displacement)
      out->span_known = 0;
  }
}
