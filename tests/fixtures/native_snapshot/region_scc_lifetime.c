#include "test_m68k_ir.c"
int main(void) {
  int failures=0;
  for(int mode=0;mode<18;++mode){
    int rc=test_typed_region_case(mode);
    printf("region_case %d %d\n",mode,rc);failures+=rc;
  }
  return failures?1:0;
}
