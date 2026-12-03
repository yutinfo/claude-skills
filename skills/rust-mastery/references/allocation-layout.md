# Allocation, layout, and custom allocators

Contents: [where memory lives](#where-memory-lives) · [Layout](#layout) · [global allocator API](#the-global-allocator-api) · [GlobalAlloc](#implementing-globalalloc) · [Allocator trait](#the-allocator-trait-stable-since-1100) · [arenas and pools](#arenas-pools-and-friends) · [std collections' memory behaviour](#how-std-collections-use-memory) · [type sizes](#type-sizes-and-struct-layout) · [DSTs](#dynamically-sized-types) · [OOM](#out-of-memory)

## Where memory lives

| Region | Lifetime | Rust constructs |
|---|---|---|
| Stack | Until the function returns (or the future/closure holding it is dropped) | locals, arguments, temporaries, `pin!` |
| Heap | Until explicitly freed by the owner's `Drop` | `Box`, `Vec`, `String`, `Rc`/`Arc`, `HashMap`, … |
| Static | Whole program | `static`, string/byte literals, promoted constants, vtables, leaked boxes |
| Thread-local | Thread lifetime | `thread_local!` |
| Inside a future | Until the future completes or is dropped | every local alive across an `.await` |
| Outside Rust's view | Whatever the other side says | `mmap`, MMIO, FFI buffers, shared memory |

A value's *bytes* are wherever its owner put them: `Vec<T>` is three words inline (pointer, capacity, length) with the elements on the heap; `[T; N]` is entirely inline; `Box<[T; N]>` is one word inline. Moving a `Vec` copies three words and never touches the elements.

`const` vs `static`: a `const` is inlined at each use (no address identity, possibly duplicated); a `static` is one memory location. Interior mutability in a `const` gives each use its own copy — lint `const_item_interior_mutations` (1.93).

## Layout

`std::alloc::Layout` = (size, alignment). Alignment is a power of two; size rounded up to alignment must not exceed `isize::MAX`.

| Constructor | Use |
|---|---|
| `Layout::new::<T>()` | one `T` |
| `Layout::array::<T>(n)?` | `n` contiguous `T`; **errors on overflow** — always use this rather than `size_of::<T>() * n` |
| `Layout::for_value(&v)` | unsized values (`[T]`, `str`, `dyn Trait`) |
| `Layout::from_size_align(size, align)?` | manual |
| `layout.extend(next)? -> (Layout, offset)` then `.pad_to_align()` | build a `repr(C)`-style struct layout at runtime (header + array) |
| `layout.repeat(n)?`, `repeat_packed`, `extend_packed`, `dangling_ptr()` (1.95) | arrays of a runtime layout; aligned dangling pointer |
| `Layout::for_value_raw(ptr)` (1.99) | from a raw pointer to a possibly-unsized value |

`mem::size_of`, `align_of`, `size_of_val`, `align_of_val`, `offset_of!` are the compile-time equivalents.

## The global allocator API

```rust,ignore
unsafe fn std::alloc::alloc(layout: Layout) -> *mut u8;          // uninitialized
unsafe fn std::alloc::alloc_zeroed(layout: Layout) -> *mut u8;
unsafe fn std::alloc::realloc(ptr: *mut u8, old: Layout, new_size: usize) -> *mut u8;
unsafe fn std::alloc::dealloc(ptr: *mut u8, layout: Layout);
fn std::alloc::handle_alloc_error(layout: Layout) -> !;
```

Contract (get any of these wrong and it is UB):
- `layout.size()` must be **non-zero** for `alloc`. Zero-sized requests never go to the allocator — use `NonNull::dangling()`.
- The result may be **null** on failure: check it and call `handle_alloc_error(layout)` (or return an error). Do not `unwrap` a null into a reference.
- `dealloc`/`realloc` must receive the **same layout** (size and alignment) the block was allocated with. `realloc` keeps the alignment; `new_size` non-zero and ≤ `isize::MAX` when rounded.
- After `realloc` succeeds, the old pointer is dead even if the address did not change. If it fails (null), the old block is still valid and still yours.
- Memory from `alloc` is uninitialized. Memory from one allocator must be freed by the same allocator — never mix Rust's with C's `malloc/free` (see `ffi.md`).

Lab `my_vec.rs` is a complete worked example, including the ZST and growth cases.

## Implementing GlobalAlloc

```rust,ignore
#[global_allocator]
static GLOBAL: MyAlloc = MyAlloc;   // exactly one per final binary; libraries should not set it
```

`unsafe trait GlobalAlloc { alloc, dealloc; provided: alloc_zeroed, realloc }`, all taking `&self`.

- Must be thread-safe (`Sync`), must not unwind, and must not rely on being called (the compiler may elide or merge allocations).
- Re-entrancy: anything inside the allocator that itself allocates recurses. Since 1.93 the global allocator may use `thread_local!` (with a `const` initializer and no destructor to be safe) and `thread::current()`. Avoid `println!`, `Vec`, `String`, `Mutex` poisoning paths.
- Return null on failure; never panic.
- Honour `layout.align()` — over-aligned requests are common (SIMD types, cache-padded atomics). Wrappers around C `malloc` must use `aligned_alloc`/`posix_memalign` above the platform's guaranteed alignment (RUSTSEC-2022-0094 was exactly this).

Typical uses: swap in `mimalloc`/`jemalloc`/`snmalloc` (often a 10–30 % win for allocation-heavy multi-threaded programs — measure), a counting/limiting wrapper (lab `tests/counting_alloc.rs`), a heap profiler (`dhat`), or the heap for a `no_std` target (`embedded-no-std.md`).

## The Allocator trait (stable since 1.100)

Per-container allocators. Stable surface in 1.100: `std::alloc::{Allocator, AllocError, Global, System}`; the methods `allocate`, `allocate_zeroed`, `deallocate`, `grow`, `grow_zeroed`, `shrink`; impls for `&A`, `&mut A`, `Box<A>`, `Rc<A>`, `Arc<A>`; and constructors on **`Box` and `Vec` only** (`Box::new_in`, `Box::from_raw_in`, `Box::into_raw_with_allocator`, `Box::allocator`, `Vec::new_in`, `Vec::with_capacity_in`, `Vec::from_raw_parts_in`, `Vec::into_raw_parts_with_allocator`, `Vec::allocator`). `String`, `VecDeque`, `HashMap`, `Rc`, `Arc` have no stable `_in` constructors yet; `Box::try_new`, `new_uninit_in`, `pin_in` and const `Vec::new_in` remain unstable (`allocator_ext`). For those — or for MSRV < 1.100 — use the `allocator-api2` crate (plus `hashbrown`, `bumpalo` with its `allocator-api2` feature).

```rust
use std::alloc::{AllocError, Allocator, Global, Layout};
use std::cell::Cell;
use std::ptr::NonNull;

/// Enforces a byte budget on whatever uses it.
pub struct Budget { remaining: Cell<usize> }

// SAFETY: every block comes from and returns to `Global` with the same
// layout; the bookkeeping never hands out memory itself, and `Budget` is not
// moved while borrowed as `&Budget` by a container.
unsafe impl Allocator for Budget {
    fn allocate(&self, layout: Layout) -> Result<NonNull<[u8]>, AllocError> {
        let left = self.remaining.get().checked_sub(layout.size()).ok_or(AllocError)?;
        let block = Global.allocate(layout)?;
        self.remaining.set(left);
        Ok(block)
    }

    unsafe fn deallocate(&self, ptr: NonNull<u8>, layout: Layout) {
        self.remaining.set(self.remaining.get() + layout.size());
        // SAFETY: `ptr` was returned by `Global.allocate(layout)` above.
        unsafe { Global.deallocate(ptr, layout) }
    }
}

fn main() {
    let budget = Budget { remaining: Cell::new(1024) };
    let mut v: Vec<u64, &Budget> = Vec::with_capacity_in(16, &budget);
    v.extend(0..16);
    assert_eq!(budget.remaining.get(), 1024 - 128);
    assert!(v.try_reserve(1000).is_err()); // over budget: an error, not an abort
    drop(v);
    assert_eq!(budget.remaining.get(), 1024);
}
```

Differences from `GlobalAlloc`: returns `Result<NonNull<[u8]>, AllocError>` (the slice may be *larger* than requested — usable capacity); zero-size requests are allowed; `grow`/`shrink` take both layouts. Requirements on an implementer: a block stays valid until deallocated or until the allocator *and all its clones* are dropped; moving the allocator must not invalidate blocks; cloned allocators must be interchangeable for freeing.

The allocator is part of the type (`Vec<T, A>`), so `Vec<T, &Bump>` and `Vec<T>` are different types — design APIs around `&[T]` to stay allocator-agnostic.

## Arenas, pools and friends

| Strategy | Alloc cost | Free | Fits | Crate / lab |
|---|---|---|---|---|
| **Bump arena** | pointer bump | all at once | per-request/per-frame/per-compilation data, ASTs, graphs | `bumpalo`, `bump-scope`; lab `arena.rs` |
| **Typed arena** | push into chunk | all at once, runs `Drop` | many values of one type with destructors | `typed-arena` |
| **Slab / pool** | free-list pop | individual, O(1) | connections, timers, nodes of one size; stable indices | `slab` (no generations), `slotmap` |
| **Generational slot map** | free-list pop + generation | individual; stale handles detected | entities, graph nodes with deletion | `slotmap`; lab `slots.rs` |
| **Object pool** | reuse | return to pool | expensive-to-build buffers/objects | a `Vec<T>` stack is usually enough |
| **Stack/LIFO allocator** | bump | reverse order / scope | nested temporary scratch | `bump-scope` scopes, `bumpalo::Bump::reset` |
| **Buffer reuse** | none | never | hot loops | `clear()` + reuse; `mem::take` |

Bump arena facts: individual frees are no-ops; destructors do **not** run (use `bumpalo::boxed::Box` or `bump-scope`'s `BumpBox`, or restrict to types without drop glue as the lab arena does); references are tied to `&'bump Bump`; reset between batches to reuse the memory. `bumpalo::collections::{Vec, String}` grow inside the arena (growth of a non-last allocation leaves the old buffer as garbage until reset).

## How std collections use memory

| Type | Inline | Heap | Growth | Notes |
|---|---|---|---|---|
| `Vec<T>` | 24 B | `cap * size_of::<T>()` | amortized ×2 | never shrinks by itself; `shrink_to_fit`, `shrink_to`; `Vec::new()` does not allocate |
| `String` | 24 B | `cap` bytes | as `Vec<u8>` | |
| `Box<[T]>` / `Box<str>` | 16 B | exact | fixed | drop the capacity word; `into_boxed_slice` may reallocate to fit |
| `Rc<T>` / `Arc<T>` | 8 B | 16 B counts + `T` | — | `Arc<str>`/`Arc<[T]>`: 16 B handle, counts + data in one block |
| `VecDeque<T>` | 32 B | ring buffer | ×2 | `make_contiguous` to get one slice |
| `HashMap<K, V>` | 48 B | ~`(size_of::<(K,V)>() + 1) * buckets`, load factor 7/8 | ×2, rehash | SwissTable; SipHash by default (DoS-resistant, slower — see `performance.md`) |
| `BTreeMap<K, V>` | 24 B | nodes of up to 11 entries | per node | ordered, cache-friendlier than a binary tree |
| `BinaryHeap<T>` | 24 B | as `Vec` | | |
| `LinkedList<T>` | 24 B | one node per element | | almost never the right choice |

`with_capacity`, `reserve`, `reserve_exact`, `try_reserve` (fallible, returns `TryReserveError`) control growth. `clear()` keeps capacity; `drain(..)`/`truncate` keep capacity; `mem::take` hands the allocation away and leaves an empty, non-allocated value.

## Type sizes and struct layout

- `repr(Rust)` reorders fields to minimize padding; `repr(C)` does not — order fields from largest alignment to smallest in FFI structs.
- Enum size = largest variant + discriminant (unless a niche absorbs it). One 400-byte variant makes every value 400 bytes: box the large variant. Lint `clippy::large_enum_variant`.
- Niches make these free: `Option<&T>`, `Option<Box<T>>`, `Option<NonNull<T>>`, `Option<NonZeroU32>`, and in practice `Option<Vec<T>>`, `Option<String>`, `Option<bool>`, `Option<char>` (only the first group is guaranteed).
- Shrinking hot types: `u32` indices instead of `usize`/pointers; `Box<str>`/`Arc<str>` instead of `String` when immutable; `Box<[T]>` instead of `Vec<T>`; `ThinVec`/`thin-vec` (8 B handle) for usually-empty vectors; bitflags instead of several `bool`s; `NonZero` ids so `Option<Id>` is free.
- Inspect: `std::mem::size_of::<T>()` in a test; `RUSTFLAGS=-Zprint-type-sizes cargo +nightly build` for every type's layout; `static_assertions::assert_eq_size!` (or `const _: () = assert!(size_of::<T>() == 16);`) to pin a size.
- Cache lines are 64 B on x86-64 (128 on Apple silicon): `#[repr(align(64))]` or `crossbeam_utils::CachePadded` to keep independently-written atomics apart (`concurrency.md`).

## Dynamically sized types

`[T]`, `str`, `dyn Trait`, and structs whose last field is one of those. They exist only behind a wide pointer (`&[T]`, `Box<str>`, `Arc<dyn Trait>`): pointer + length or pointer + vtable.

- `?Sized` bound to accept them generically: `fn show<T: ?Sized + Debug>(x: &T)`.
- Build a wide pointer from parts with `ptr::slice_from_raw_parts(_mut)` / `NonNull::slice_from_raw_parts`; get the length of a raw slice with `.len()` (no dereference).
- Custom DST (header + trailing slice in one allocation): `#[repr(C)] struct Node<T: ?Sized> { hdr: Header, data: T }`, create `Box<Node<[u8; N]>>` and unsize-coerce to `Box<Node<[u8]>>`; or compute the layout with `Layout::extend` and construct through raw pointers. Crates: `slice-dst`, `triomphe::ThinArc`. `ptr_metadata` (the general API) is still unstable.
- `dyn Trait` vtable holds size, alignment, `drop_in_place`, and the methods. Comparing `dyn` pointers with `ptr::eq` also compares vtables (may differ for the same object across codegen units) — compare `ptr.cast::<()>()` (or use `ptr::addr_eq`) for identity.

## Out of memory

- Default: `handle_alloc_error` → abort (not a panic — destructors do not run).
- Fallible paths for code that must survive OOM: `Vec::try_reserve(_exact)`, `String::try_reserve`, `HashMap::try_reserve`, the `Allocator` trait's `Result`, and custom containers. `Box::try_new` is still unstable.
- On Linux, overcommit means allocation "succeeds" and the process is killed later on first touch — fallible allocation is only a real guarantee on embedded/`no_std` or with overcommit disabled.
- Capacity overflow (`with_capacity(usize::MAX)`) panics rather than aborts.
- Stack overflow is caught by guard pages on mainstream OSes (abort with a message), **not** on most embedded targets. Move large arrays to the heap or statics; make deep recursion iterative, or grow the stack with the `stacker` crate.
