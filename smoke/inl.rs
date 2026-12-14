// cpp-kit smoke target in Rust, built -C opt-level=2: a function inlined
// twice, one line of it with code in one copy only.
use std::io::Write;
use std::time::Duration;

#[inline(never)]
fn bump(v: i32) -> i32 { v * 3 }
#[inline(always)]
fn fold(mut v: i32, neg: bool) -> i32 {
    if neg {
        v = bump(v);
    }

    v + 1
}

#[inline(never)]
fn pos(i: i32) -> i32 { fold(i, false) }

#[inline(never)]
fn negv(i: i32) -> i32 { fold(i, true) }

fn main() {
    let mut i: i32 = 1;
    loop {
        println!("inl {} {} {}", i, pos(i), negv(i));
        std::io::stdout().flush().unwrap();
        i += 1;
        std::thread::sleep(Duration::from_millis(100));
    }
}
