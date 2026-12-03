//! Prints how many heap allocations `top_words` performs on a fixed input.
//! Run: cargo test --release --test allocs -- --nocapture

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicU64, Ordering};

struct Counting;
static ALLOCS: AtomicU64 = AtomicU64::new(0);

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCS.fetch_add(1, Ordering::Relaxed);
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        ALLOCS.fetch_add(1, Ordering::Relaxed);
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

fn sample() -> String {
    let levels = ["INFO", "WARN", "ERROR", "DEBUG"];
    let subsystems = ["db", "cache", "auth", "http", "queue", "scheduler", "storage"];
    let mut s = String::new();
    for i in 0..20_000u32 {
        let level = levels[(i % 7 % 4) as usize];
        let sub = subsystems[(i * 31 % 7) as usize];
        s.push_str(&format!("2026-12-02T10:{:02}:{:02} {level} {sub} request_id={} took {}ms status=Ok\n", i / 60 % 60, i % 60, i % 500, i % 97));
    }
    s
}

#[test]
fn allocation_count() {
    let text = sample();
    let before = ALLOCS.load(Ordering::Relaxed);
    let top = logstats::top_words(&text, 5);
    let used = ALLOCS.load(Ordering::Relaxed) - before;
    println!("ALLOCATIONS={used}");
    println!("TOP={top:?}");
    assert_eq!(top.len(), 5);
}
