// cpp-kit smoke target in Rust: a loop that calls methods on a struct
// with a String and a Vec, for gdb's Rust parser and printers.
use std::io::Write;
use std::time::Duration;

#[allow(dead_code)] // name is read by the debugger only
struct Obj {
    counter: i32,
    last: i32,
    name: String,
    seen: Vec<i32>,
}

impl Obj {
    #[inline(never)]
    fn step(&mut self, x: i32) -> i32 {
        self.counter += x;
        self.last = x;
        self.seen.push(x);
        if self.seen.len() > 3 {
            self.seen.remove(0);
        }
        self.counter
    }

    #[inline(never)]
    fn step2(&mut self, x: i32, y: i32) -> i32 {
        self.step(x) + y
    }
}

#[inline(never)]
fn tick(o: &mut Obj, i: i32) {
    let r = if i % 2 == 1 { o.step(i) } else { o.step2(i, 0) };
    println!("tick {} -> {} last {}", i, r, o.last);
    std::io::stdout().flush().unwrap();
}

fn main() {
    let mut o = Obj { counter: 0, last: 0, name: String::from("smoke"), seen: Vec::new() };
    let mut i = 1;
    loop {
        tick(&mut o, i);
        i += 1;
        std::thread::sleep(Duration::from_millis(100));
    }
}
