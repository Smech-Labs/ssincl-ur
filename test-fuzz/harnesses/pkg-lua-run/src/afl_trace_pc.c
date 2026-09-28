/*
 * gcc's -fsanitize-coverage=trace-pc calls this at every edge of the
 * instrumented lua sources. bolero's AFL runtime only implements clang's
 * trace_pc_guard, so hash the call site into AFL's map here, the way
 * afl-llvm-rt does for guards. Weak: outside an AFL build there is no
 * map and the hook does nothing.
 */
#include <stdint.h>

extern uint8_t *__afl_area_ptr __attribute__((weak));
static __thread uintptr_t prev_loc;

__attribute__((no_sanitize_coverage)) void __sanitizer_cov_trace_pc(void) {
  uint8_t *area = &__afl_area_ptr ? __afl_area_ptr : 0;
  if (!area)
    return;
  uintptr_t pc = (uintptr_t)__builtin_return_address(0);
  uintptr_t cur = ((pc >> 4) ^ (pc << 8)) & 0xffff;
  area[cur ^ prev_loc]++;
  prev_loc = cur >> 1;
}
