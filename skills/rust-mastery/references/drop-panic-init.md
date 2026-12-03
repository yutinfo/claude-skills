# Drop, panic safety, and uninitialized memory

Contents: [drop order](#drop-order) · [what Drop can and cannot do](#what-drop-can-and-cannot-do) · [leaks](#leaks-are-safe) · [ManuallyDrop & forget](#manuallydrop-and-forget) · [drop check](#drop-check-and-phantomdata) · [panic safety](#panic-safety) · [guards](#guard-patterns) · [MaybeUninit](#maybeuninit) · [in-place and partial init](#partial-and-in-place-initialization)

## Drop order

| Thing | Order |
|---|---|
| Local variables | reverse of declaration (last declared drops first) |
| Function parameters | after all locals |
| Struct fields, tuple fields, enum variant fields | **declaration order** (first field first) |
| Array / `Vec` / slice elements | index order (0 first) |
| Temporaries | end of the enclosing *statement*, reverse creation order |
| Closure captures | **unspecified** |
| A value with `impl Drop` | its `drop` runs first, then its fields |

Things that depend on this:
- A field that borrows (by raw pointer) from another field must be declared **before** the field it points into, so it is dropped first.
- A guard declared earlier is released later: `let a = m1.lock(); let b = m2.lock();` releases `b` then `a`.
- `let _ = expr;` drops immediately; `let _guard = expr;` keeps it to end of scope. `_` is not a binding.
- Temporaries in a `match`/`if let` scrutinee live for the whole block: `match map.lock().unwrap().get(k) { … }` holds the lock through every arm (classic self-deadlock). Bind the result first.
- **Edition 2024 changes**: temporaries in an `if let` scrutinee drop *before* the `else` block; temporaries in a block's tail expression drop *before* the block's locals (fixes "borrowed value does not live long enough" on `cell.borrow().len()` as a tail expression). Code migrated from 2021 can therefore release locks earlier than before — `cargo fix --edition` flags the cases.
- Temporary lifetime extension: `let r = &make();` keeps the temporary alive as long as `r`; `let r = f(&make());` does not (E0716).
- 1.91: bindings in a pattern drop in written order; 1.94: closures capture more precisely around patterns — both can shift *when* a destructor runs.

## What Drop can and cannot do

- `drop(&mut self)`: you cannot move fields out. To consume a field in `drop` (join a thread, send a value), hold it as `Option<T>` and `take()` it, or `ManuallyDrop<T>` and `ManuallyDrop::take` (unsafe; never touch it again).
- `Drop` and `Copy` are mutually exclusive. A type with `Drop` cannot be destructured by value.
- `Drop` cannot fail or be async. Offer an explicit `close(self) -> Result<..>` / `async fn shutdown(self)` and make `Drop` a best-effort fallback.
- A panic inside `drop` while already unwinding aborts the process. Destructors should not panic; if they call user code, consider `catch_unwind` or documenting the abort.
- Recursive ownership (`Box<Node>` chains, deep trees) drops recursively and can overflow the stack — write an iterative `Drop` that unlinks nodes in a loop (lab `linked_list.rs`).
- `mem::needs_drop::<T>()` lets generic containers skip element destruction loops.
- A pinned value's `drop` still receives `&mut self`; treat it as `Pin<&mut Self>` (do not move fields out).

## Leaks are safe

`mem::forget`, `Box::leak`, `Rc` cycles, `ManuallyDrop`, a thread that never finishes — all safe. Therefore:

> **No `unsafe` code may rely on a destructor running for soundness.**

This killed the original scoped-thread API (a `JoinGuard` could be forgotten, leaving a thread with dangling borrows). The fixes are instructive:
- **Closure scope** instead of guard: `thread::scope(|s| …)` joins before returning; the caller cannot skip it.
- **Pre-poisoning**: set the structure to a safe state *before* handing out the guard, restore in `Drop`. `Vec::drain` sets `len = 0` up front: forgetting the `Drain` leaks elements but cannot expose moved-from slots.
- **Pin's drop guarantee** is the one place Rust promises something about destructors: pinned memory is not *reused* until `drop` has run — and leaking never reuses it.

Leaks are still bugs to hunt: `Rc` cycles (break with `Weak`), unbounded caches/channels, forgotten `JoinHandle`s holding `Arc`s, `Box::leak` in a loop. Miri's leak checker and `cargo test` under LSan find them.

## ManuallyDrop and forget

- `ManuallyDrop<T>` — a `T` whose destructor the compiler will not run. Safe to create and deref. Use it to take over a value's resources (`let me = ManuallyDrop::new(self);` then `ptr::read` fields — lab `my_vec.rs::into_iter`), to control field drop order, or to store a value that is destroyed earlier than its container (lab `my_arc.rs`).
- Prefer `ManuallyDrop::new(x)` to `mem::forget(x)` when you still need to read from `x`: `forget` moves `x`, which under the aliasing rules can invalidate pointers previously derived from it.
- `ptr::drop_in_place(p)` runs the destructor of `*p` without moving it — required for unsized values and pinned data; on a slice pointer it drops every element and keeps going if one panics.
- `mem::replace(&mut slot, new)` / `mem::take` — move out while leaving a valid value; the safe alternative to `ptr::read` + `ptr::write`.

## Drop check and PhantomData

- A type with `impl<T> Drop` requires every generic argument (lifetimes included) to **strictly outlive** the value, because `drop` might touch borrowed data. This is why `let (a, b); a = Guard(&b);`-style same-scope cycles are rejected only for types with destructors.
- Since RFC 1238, a `Drop` impl is enough for drop check; `PhantomData<T>` is *not* needed just for that. It is still what sets **variance and auto traits** for raw-pointer types, and it matters for drop check when a type has drop glue through a raw pointer but no `Drop` impl of its own.
- `#[may_dangle]` (the escape hatch `Vec` uses so `Vec<&'a T>` may outlive `'a` by a hair) is unstable.

## Panic safety

A panic unwinds the stack, running every destructor on the way. Unsafe code must therefore be correct **at every point where a panic can start**, i.e. at every call into code you did not write:

- `T::drop`, `T::clone`, `T::default`, `PartialEq`/`Ord`/`Hash`, `Deref`, `Display`/`Debug`, `Iterator::next`, any closure, any allocation (`handle_alloc_error` may unwind in some configurations), indexing/slicing, arithmetic in debug builds, `unwrap`/`expect`.

Two levels:
- **Minimal (required)**: after a panic, no UB — no double drop, no use of uninitialized or moved-from memory, no dangling pointer.
- **Maximal (nice)**: the structure is also logically consistent. `Mutex` poisoning and `UnwindSafe` exist to flag when it might not be.

Techniques, in order of preference:

1. **Do all fallible work before touching the invariant.** Compute/clone/allocate into locals, then commit with operations that cannot panic (pointer writes, integer assignments).
2. **Commit the length last, or lower it first.** While elements are being *added*, bump `len` only after each is written. While elements are being *removed or moved*, set `len` to the safe prefix first (lab `my_vec.rs::truncate`; `Vec::drain`, `retain`).
3. **A guard that repairs on unwind** (next section).
4. **Abort** when no consistent state exists (lab `init.rs::replace_with`). `extern "C" fn` boundaries abort on unwind automatically (1.81).

```rust
use std::ptr;

/// Sound `retain`-like loop: a hole exists while elements are shifted, so a
/// guard restores a valid `len` if `keep` panics.
pub fn retain_with_guard<T>(v: &mut Vec<T>, mut keep: impl FnMut(&T) -> bool) {
    struct Guard<'a, T> { v: &'a mut Vec<T>, read: usize, write: usize, original_len: usize }
    impl<T> Drop for Guard<'_, T> {
        fn drop(&mut self) {
            // Move the unprocessed tail down over the hole, then fix len.
            let tail = self.original_len - self.read;
            // SAFETY: [read, original_len) are initialized and unprocessed;
            // [write, read) is the hole of already moved-out/dropped slots.
            unsafe {
                let p = self.v.as_mut_ptr();
                ptr::copy(p.add(self.read), p.add(self.write), tail);
                self.v.set_len(self.write + tail);
            }
        }
    }

    let original_len = v.len();
    // SAFETY: 0 <= len; elements beyond are tracked by the guard, so a panic
    // can never let `Vec::drop` see a moved-from slot.
    unsafe { v.set_len(0) };
    let mut g = Guard { v, read: 0, write: 0, original_len };
    while g.read < g.original_len {
        // SAFETY: `read` is in bounds of the original, still-initialized range.
        let cur = unsafe { g.v.as_mut_ptr().add(g.read) };
        // SAFETY: `cur` points at an initialized element nobody else borrows.
        if keep(unsafe { &*cur }) {
            // SAFETY: `write <= read`; moving the element down into the hole
            // (or onto itself) keeps exactly one copy live.
            unsafe { ptr::copy(cur, g.v.as_mut_ptr().add(g.write), 1) };
            g.write += 1;
            g.read += 1;
        } else {
            g.read += 1; // count it processed *before* its destructor can panic
            // SAFETY: initialized, and now outside both live ranges.
            unsafe { ptr::drop_in_place(cur) };
        }
    }
    // Normal exit: the guard's Drop does the (empty) tail move and sets len.
}

fn main() {
    let mut v: Vec<String> = (0..10).map(|i| i.to_string()).collect();
    retain_with_guard(&mut v, |s| s.len() == 1 && s != "3");
    assert_eq!(v.len(), 9);
}
```

(std's `Vec::retain` exists; this shows the shape for your own containers.)

## Guard patterns

| Pattern | Use |
|---|---|
| **Drop guard owning the finished part** | Incremental construction: guard drops what exists so far; `mem::forget(guard)` on success (lab `init.rs::array_from_fn`) |
| **Repair guard** | Restores an invariant (length, hole) on unwind and on normal exit (above) |
| **Free guard** | Releases a buffer even if element destructors panic (lab `my_vec.rs::FreeBuf` — Miri's leak checker found the version without it) |
| **Abort bomb** | `struct Bomb; impl Drop { abort() }`, forgotten on success — when unwinding would be unsound |
| **`mem::DropGuard`** (1.100) / `scopeguard::defer!` | Ad-hoc cleanup closures |
| **Commit flag** | Guard with `committed: bool`; `Drop` rolls back unless set (transactions, temp files) |

## MaybeUninit

`MaybeUninit<T>` is "maybe a `T`, maybe garbage"; the compiler assumes nothing about it and never drops its contents.

| Operation | Notes |
|---|---|
| `MaybeUninit::uninit()`, `[const { MaybeUninit::uninit() }; N]` | create; `uninit_array` is unstable, the inline-const form is the stable idiom |
| `.write(v) -> &mut T` | initialize (does not drop previous contents) |
| `.as_ptr()` / `.as_mut_ptr()` | raw access, e.g. for FFI out-parameters |
| `.assume_init()` | by value; UB if not fully initialized |
| `.assume_init_ref()` / `_mut()` / `assume_init_drop()` / `assume_init_read()` | in place; same precondition |
| `Box::<T>::new_uninit()`, `Box::new_uninit_slice(n)`, `Rc`/`Arc` equivalents (1.82), `new_zeroed` (1.92) | heap, no stack copy; then `Box::write` (1.87) or `assume_init` |
| `Vec::spare_capacity_mut() -> &mut [MaybeUninit<T>]` + `set_len` | fill a buffer without zeroing (lab `init.rs::fill_spare`) |
| slice helpers (1.93): `assume_init_ref/mut/drop`, `write_copy_of_slice`, `write_clone_of_slice` | bulk operations |

Rules:
- Never form `&T`/`&mut T` to uninitialized memory — pass `&mut MaybeUninit<T>`, `&mut [MaybeUninit<u8>]`, or a raw pointer. Initialize struct fields through `&raw mut (*p).field` + `write`.
- `MaybeUninit<T>` has no niche: `Option<MaybeUninit<&T>>` is two words.
- Zeroed is not the same as initialized: `mem::zeroed::<&T>()` / `::<NonZeroU8>()` / `::<fn()>()` are instant UB. It is fine for integers, floats, raw pointers, `Option<&T>`, `Option<Box<T>>`, and `repr(C)` structs of those (`bytemuck::Zeroable` checks it).
- A C function that fills an out-parameter: `let mut out = MaybeUninit::<T>::uninit(); if c_fn(out.as_mut_ptr()) == 0 { out.assume_init() }` — only on the success path.

## Partial and in-place initialization

- **Large values**: `Box::new([0u8; 1 << 20])` may build the array on the stack first and overflow it in debug builds. Use `vec![0u8; n].into_boxed_slice()`, `Box::new_zeroed_slice`, or `Box::<T>::new_uninit()` and initialize through the pointer.
- **Field by field**: allocate `Box<MaybeUninit<S>>`, write each field with `(&raw mut (*p).field).write(v)`, track progress with a guard if any field constructor can panic, then `assume_init`.
- **Arrays**: `std::array::from_fn` first; the manual version with a guard is lab `init.rs`.
- **Collecting fallibly**: `iter.collect::<Result<Vec<_>, _>>()` and `try_from_fn`-style loops with `?` leave no partial state to clean up — prefer them to manual `MaybeUninit`.
- Stable placement/in-place init does not exist yet (2026 project goal); `pin-init` covers the pinned case used by Rust-for-Linux.
