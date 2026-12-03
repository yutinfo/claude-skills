//! A `GlobalAlloc` wrapper that counts allocations — the cheapest way to turn
//! "this path must not allocate" into a regression test.
//!
//! Integration test on purpose: `#[global_allocator]` is per-binary, and this
//! file compiles to its own binary.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

struct Counting;

thread_local! {
    // `const` init + no destructor: safe to touch from inside the allocator
    // (a lazily-initialized or dropping TLS slot could allocate re-entrantly).
    static ALLOCS: Cell<u64> = const { Cell::new(0) };
    static BYTES: Cell<u64> = const { Cell::new(0) };
}

// SAFETY: defers entirely to `System`, which upholds the `GlobalAlloc`
// contract; the bookkeeping neither allocates nor unwinds.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCS.with(|c| c.set(c.get() + 1));
        BYTES.with(|c| c.set(c.get() + layout.size() as u64));
        // SAFETY: forwarded with the caller's guarantees.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: forwarded with the caller's guarantees.
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        ALLOCS.with(|c| c.set(c.get() + 1));
        BYTES.with(|c| c.set(c.get() + new_size.saturating_sub(layout.size()) as u64));
        // SAFETY: forwarded with the caller's guarantees.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

/// Allocations performed by `f` on the current thread.
fn allocations_in<R>(f: impl FnOnce() -> R) -> (R, u64) {
    let before = ALLOCS.with(Cell::get);
    let result = f();
    (result, ALLOCS.with(Cell::get) - before)
}

#[test]
fn preallocation_removes_regrowth() {
    let (_, grown) = allocations_in(|| {
        let mut v = Vec::new();
        for i in 0..1000u32 {
            v.push(i);
        }
        v
    });
    let (_, reserved) = allocations_in(|| {
        let mut v = Vec::with_capacity(1000);
        for i in 0..1000u32 {
            v.push(i);
        }
        v
    });
    assert_eq!(reserved, 1);
    assert!(grown > reserved, "amortized doubling reallocates: {grown} allocations");
}

#[test]
fn hot_path_is_allocation_free() {
    let mut scratch = String::with_capacity(64);
    let words = ["alpha", "beta", "gamma"];
    let (total, allocs) = allocations_in(|| {
        let mut total = 0;
        for w in words {
            scratch.clear(); // keeps capacity
            scratch.push_str(w);
            scratch.make_ascii_uppercase();
            total += scratch.len();
        }
        total
    });
    assert_eq!((total, allocs), (14, 0));
}

#[test]
fn arena_batches_allocations() {
    let arena = memlab::arena::Arena::new();
    let (_, allocs) = allocations_in(|| {
        for i in 0..500u64 {
            arena.alloc(i);
        }
    });
    assert!(allocs <= 6, "500 values, {allocs} trips to the system allocator");
}
