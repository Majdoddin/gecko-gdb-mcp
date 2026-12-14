// cpp-kit smoke target in C: a loop that calls functions on a struct.
#include <stdio.h>
#include <unistd.h>

struct Obj {
  int counter;
  int last;
};

__attribute__((noinline)) int obj_step(struct Obj *o, int x) {
  o->counter += x;
  o->last = x;
  return o->counter;
}

__attribute__((noinline)) int obj_step2(struct Obj *o, int x, int y) {
  return obj_step(o, x) + y;
}

__attribute__((noinline)) void tick(struct Obj *o, int i) {
  int r = (i % 2) ? obj_step(o, i) : obj_step2(o, i, 0);
  printf("tick %d -> %d last %d\n", i, r, o->last);
  fflush(stdout);
}

int main(void) {
  struct Obj o = {0, 0};
  for (int i = 1;; i++) {
    tick(&o, i);
    usleep(100000);
  }
}
