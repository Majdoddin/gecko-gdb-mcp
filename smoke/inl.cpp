// cpp-kit smoke target, built -O2: a function gdb inlines twice, one
// line of it with code in one copy only.
#include <cstdio>
#include <unistd.h>

__attribute__((noinline)) int bump(int v) { return v * 3; }
static inline __attribute__((always_inline)) int fold(int v, bool neg) {
  if (neg) {
    v = bump(v);
  }

  return v + 1;
}

__attribute__((noinline)) int pos(int i) { return fold(i, false); }

__attribute__((noinline)) int negv(int i) { return fold(i, true); }

int main() {
  for (int i = 1;; i++) {
    printf("inl %d %d %d\n", i, pos(i), negv(i));
    fflush(stdout);
    usleep(100000);
  }
}
