// cpp-kit smoke target: a loop that calls methods and raises SIGPIPE.
#include <csignal>
#include <cstdio>
#include <unistd.h>

struct Obj {
  int counter = 0;
  int last = 0;
  __attribute__((noinline)) int step(int x);
  __attribute__((noinline)) int step(int x, int y);
};

int Obj::step(int x) {
  counter += x;
  last = x;
  return counter;
}

int Obj::step(int x, int y) { return step(x) + y; }

static void on_pipe(int) {}

__attribute__((noinline)) void tick(Obj *o, int i) {
  int r = (i % 2) ? o->step(i) : o->step(i, 0);
  if (i % 5 == 0) raise(SIGPIPE);
  printf("tick %d -> %d last %d\n", i, r, o->last);
  fflush(stdout);
}

int main() {
  Obj o;
  signal(SIGPIPE, on_pipe);
  for (int i = 1;; i++) {
    tick(&o, i);
    usleep(100000);
  }
}
