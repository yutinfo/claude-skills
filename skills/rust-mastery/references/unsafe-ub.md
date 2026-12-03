# Unsafe Rust and undefined behaviour

Checked against the Rust Reference, `core::ptr` docs, Miri README and UCG on 2026-12-02. Items marked **UNDECIDED** are officially unsettled — take the conservative reading.

Contents: [what unsafe allows](#what-unsafe-allows) · [UB list](#the-ub-list) · [validity](#validity-invariants) · [pointer rules](#pointer-rules) · [provenance](#provenance) · [aliasing](#aliasing) · [layout](#layout-and-repr) · [transmute](#transmute-and-casts) · [checklist](#review-checklist) · [bug classes](#bug-classes-seen-in-the-wild)

## What unsafe allows

Exactly five extra powers: dereference a raw pointer; call an `unsafe fn` (including FFI and intrinsics); access a `static mut` or `extern` static; implement an `unsafe trait`; access a `union` field. Nothing else changes — borrow checking, type checking and all rules below still apply.

Edition 2024: the body of an `unsafe fn` is *not* an unsafe block (`unsafe_op_in_unsafe_fn` warns); `extern` blocks are written `unsafe extern "C" { … }` with items individually marked `safe`/`unsafe`; attributes that can break soundness are written `#[unsafe(no_mangle)]`, `#[unsafe(export_name = "…")]`, `#[unsafe(link_section = "…")]`; references to `static mut` are denied (`static_mut_refs`) — use `&raw const/mut STATIC` or, better, an interior-mutable `static`.

**Safety invariant vs validity invariant.** *Validity* is what the compiler assumes of every value at all times (a `bool` is 0 or 1) — breaking it is instant UB. *Safety* is what safe code may assume of a type (a `String` is UTF-8, a `Vec`'s `len <= cap`) — it may be broken temporarily inside the module, but must hold whenever control reaches safe code that could observe it, including via a panic.

## The UB list

From the Reference ("not exhaustive; may grow or shrink"):

1. **Data race.**
2. **Load/store through a place that is dangling or based on a misaligned pointer.**
3. **Out-of-bounds place projection** (field/index offsets violating `ptr::offset` rules).
4. **Breaking the aliasing rules** (details UNDECIDED; see below).
5. **Mutating immutable bytes**: anything reachable through a shared reference (transitively through `&`, `&mut`, `Box`) outside an `UnsafeCell`; immutable bindings; non-interior-mutable `static`s; promoted constants. A write that does not change the value still counts.
6. **Invoking UB via intrinsics**, or code compiled with `target_feature`s the CPU lacks.
7. **Calling a function with the wrong ABI, or unwinding out of a frame that does not allow it.**
8. **Producing an invalid value** — on assignment, read, argument passing, or return, even if never used.
9. **Incorrect inline assembly.**
10. **Violating runtime assumptions**: deallocating a Rust stack frame without running its destructors (`longjmp` over frames with `Drop`); non-default float rounding mode on return to Rust; `extern static` smaller/less aligned than declared.

Not UB (safe, though usually bugs): leaks, deadlocks, integer overflow (panics in debug, wraps in release), aborts, exiting without running destructors, logic errors from lying `Ord`/`Hash` impls.

## Validity invariants

| Type | Must be |
|---|---|
| `bool` | `0` or `1` |
| `char` | a Unicode scalar value (not a surrogate, ≤ `0x10FFFF`) |
| integers, floats, raw pointers | **initialized** (uninitialized integers are UB to *produce*, not merely unspecified) |
| `!` | cannot exist |
| `fn` pointer | non-null |
| `&T`, `&mut T`, `Box<T>` | non-null, aligned, not dangling, pointing to a valid `T` (the "valid pointee" part is still debated — assume it is required) |
| wide pointer metadata | slice length such that total size ≤ `isize::MAX`; `dyn` vtable is a real vtable for that trait |
| `str` | same as `[u8]` — UTF-8 is a *safety* invariant, not validity (so `from_utf8_unchecked` on bad bytes is not instantly UB, but any `str` method may then be) |
| enum | a declared discriminant, with valid fields |
| struct/tuple/array | every field valid |
| union | **UNDECIDED**; anything safe code could produce is valid |
| `NonNull`, `NonZero*` | non-zero |
| `MaybeUninit<T>` | anything, including uninitialized |

Padding bytes and `MaybeUninit`/union contents are the only places uninitialized memory may sit. Reading padding as an integer (`transmute::<Padded, [u8; N]>`) produces uninitialized `u8`s → UB.

Consequences people miss:
- `let x: u32 = MaybeUninit::uninit().assume_init();` is UB even if `x` is never read. So is `mem::uninitialized()` and usually `mem::zeroed()` for types with a non-zero requirement (references, `NonNull`, `fn` pointers, most enums without a zero variant).
- `&mut *ptr` asserts validity, alignment and uniqueness *at that moment*, "even if the result is unused". To get a field address without that assertion use `&raw mut (*ptr).field`.
- `Vec::set_len(n)` over uninitialized `u8` and then handing `&mut [u8]` to `Read::read` is UB-prone (RUSTSEC-2021-0086): the callee may read the buffer. Use `spare_capacity_mut()` + `MaybeUninit`, zero it, or `read_buf` where available.

## Pointer rules

`core::ptr` docs: "the precise rules for validity are not determined yet"; the guaranteed minimum is:

- **Null is never valid** for a read/write of size > 0. For size-0 accesses any non-null *aligned* pointer works (`NonNull::dangling()`); `read`/`write` additionally tolerate null at size 0.
- **Valid** = dereferenceable: the accessed range lies within the single live *allocation* the pointer's provenance derives from. Each `let`, each heap block, each `static` is its own allocation.
- **Alignment** is a separate requirement of most operations; use `read_unaligned`/`write_unaligned` for unaligned data (packed structs, byte buffers).
- **`add`/`offset`/`sub`**: the offset in bytes must fit `isize`, and if non-zero, both the start and the result must be in bounds of (or one past the end of) the *same* allocation. An offset of 0 is always fine. `wrapping_add` and `with_addr` never cause UB by themselves (but dereferencing an out-of-bounds result does).
- **`offset_from`**: both pointers into the same allocation, distance a multiple of `size_of::<T>()`. `offset_from_unsigned` (1.87) additionally requires `self >= origin`.
- An allocation is never larger than `isize::MAX` bytes — the reason `Layout` rejects bigger sizes, and why capacity arithmetic must use checked operations (RUSTSEC-2026-0007 `bytes`, RUSTSEC-2026-0186 `memmap2`).
- `ptr::read` makes a bitwise copy without invalidating the source: you now have two owners of a non-`Copy` value and must ensure exactly one is dropped. `ptr::write` overwrites without dropping the old value. `*p = v` drops the old value first — UB if the destination was uninitialized.
- `copy` = `memmove` (overlap ok), `copy_nonoverlapping` = `memcpy`. Argument order is `(src, dst, count)`, count in elements.

Prefer `NonNull<T>` over `*mut T` in data structures (niche for `Option`, covariance, intent). It has the full pointer API (`add`, `read`, `write`, `as_ref`, `as_mut`, `cast`).

## Provenance

A pointer is an address **plus provenance**: permission to access a specific allocation (which bytes, until when, read or write). Two pointers with equal addresses can have different provenance, and only the one with the right provenance may be dereferenced.

- Provenance is inherited by everything derived from a pointer (`add`, `cast`, field projection, reborrow) and can only shrink.
- A shared reference's provenance never permits writes outside `UnsafeCell` — so `&T as *const T as *mut T` then writing is UB regardless of whether you "own" the data. Derive mutable pointers from `&mut`, `&raw mut`, `as_mut_ptr()`, or the allocator's return value.
- **Strict provenance** (stable 1.84) — never round-trip through `usize`:
  - `p.addr()` — address only, no provenance kept.
  - `p.with_addr(a)` / `p.map_addr(|a| …)` — new address, *same provenance* (pointer tagging, alignment; see lab `arena.rs`).
  - `ptr::without_provenance(a)` / `ptr::dangling()` — a pointer that may not access anything (sentinels, ZST pointers).
- **Exposed provenance** (FFI, MMIO, legacy): `p.expose_provenance()` (same as `p as usize`) and `ptr::with_exposed_provenance(a)` (same as `a as *const T`). Works, but the semantics are "on much less solid footing" and Miri can miss bugs in such code. MMIO addresses outside the Rust abstract machine are fine with exposed provenance.
- Transmuting a pointer to an integer discards provenance without exposing it; transmuting back yields a pointer you cannot use. In `const` contexts pointer→integer transmute is UB outright.
- XOR-linked lists, pointer hashing-then-recovering, and "store a pointer in an `AtomicUsize`" all need either `AtomicPtr` + `map_addr` or exposed provenance.

## Aliasing

Guaranteed outline (Reference):
- While a `&T` is live, the bytes it points to (outside `UnsafeCell`) are not mutated by anyone.
- While a `&mut T` is live, the bytes are not read or written through any pointer not derived from it, and no other reference to them exists. "No exceptions" — `UnsafeCell` does not relax `&mut`.
- `Box<T>` is currently treated like a unique reference (moving a `Box` invalidates raw pointers previously derived from it — get the raw pointer with `Box::into_raw`/`Box::as_mut_ptr` (1.98) and keep it as the source of truth). The docs call this "not normative … possibly being relaxed".
- A reference passed as a function argument is live for the *whole call*, even if not used again (this is why `fn f(a: &mut T, b: *mut T)` with `b` aliasing `a` is UB to use, and why freeing memory a parameter reference points to is UB before the function returns). Exception: `&T` where `T` contains `UnsafeCell`.
- The rules apply to references nested in fields, not behind a further pointer indirection.

The exact model is **UNDECIDED**. Two experimental models exist in Miri:

| | Stacked Borrows (Miri default) | Tree Borrows (`-Zmiri-tree-borrows`) |
|---|---|---|
| Creating a new `&mut` to a place | immediately invalidates sibling raw pointers/references | siblings die only when a write actually happens through the new `&mut` |
| Raw pointer derived from `&mut` | gets its own tag | shares the parent's tag |
| Reference to one field used to reach the rest of the struct (`container_of`, header before payload) | UB | allowed (flagged as possibly becoming UB) |
| `&mut` never written through | still asserts uniqueness on creation | acts like a shared reference until first write |
| Two-phase borrows (`v.push(v.len())`) | special-cased | modelled natively |

Miri's README: the final model "will likely be stricter than Tree Borrows". **Write code that passes both.** Rules of thumb that satisfy both:

1. Derive each raw pointer **once**, from the broadest thing you need (`&raw mut`, `as_mut_ptr()`, `Box::into_raw`, the allocator), and derive everything else from *that pointer*, not from fresh references.
2. Do not interleave: after creating a `&mut` to some memory, earlier raw pointers into the same memory are dead; re-derive them after the `&mut` is no longer used (lab `self_ref.rs::refresh`).
3. Stay in raw-pointer land inside data structures; materialize `&`/`&mut` only to the smallest part needed (`&mut (*node).elem`, not `&mut *node`) and only for the duration handed to the caller (lab `linked_list.rs`).
4. To access beyond one field or element, keep a pointer to the *whole* object. `slice.as_ptr()` covers the slice; `&slice[0] as *const T` covers one element.
5. Never create `&mut` to memory another thread or a C library may be touching; use raw pointers, atomics, or `UnsafeCell`.
6. `UnsafeCell<T>` is the *only* legal way to mutate through `&`. `&UnsafeCell<T>` → `.get()` → `*mut T`. Casting `&T` to `*mut T` is never it.

## Layout and repr

- **`repr(Rust)`** (default): field order, padding and niche use are unspecified and can change between compiler versions or with `-Zrandomize-layout`. Only guaranteed: fields are aligned and do not overlap; size is a multiple of alignment. Never transmute between two different `repr(Rust)` types, even with identical field lists. Tuples and closures are `repr(Rust)`.
- **`repr(C)`**: declaration order, C padding rules. Required for FFI structs and for any pointer-cast/`offset_of!`-based layout reasoning. `repr(C)` enums have C `int`-like size; `repr(u8)`/`repr(i32)` fix the discriminant type; `repr(C, u8)` on a data-carrying enum gives a defined tagged-union layout.
- **`repr(transparent)`**: same layout *and ABI* as the single non-zero-sized field. Required to soundly cast `&Wrapper` ↔ `&Inner` or pass a newtype over FFI.
- **`repr(packed)`** / `repr(packed(N))`: fields may be unaligned. Taking `&field` is a compile error (it would be UB); copy the field out, or use `&raw const s.field` + `read_unaligned`. Cannot be pinned safely (drop moves fields). **`repr(align(N))`**: raise alignment (cache-line padding, SIMD).
- **Arrays/slices**: contiguous, element `i` at `i * size_of::<T>()`, no padding between elements. `[T; N]`, `[T]` and `Vec<T>`'s buffer share element layout. `str` is laid out as `[u8]`.
- **Pointers**: thin pointers have `usize` size/alignment; `&T`, `&mut T`, `*const T`, `*mut T`, `NonNull<T>`, `Box<T>` (global allocator) share a layout for the same `T`. Wide pointers are currently two words (pointer + length/vtable) but only "at least as large as thin" is promised.
- **Niche guarantee**: `Option<T>` has the same size, alignment and ABI as `T` — with `None` as all-zero for sized pointees — exactly for `&U`, `&mut U`, `Box<U>`, `fn` pointers, `NonNull<U>`, `NonZero*`, and `repr(transparent)` wrappers of those. Other niche uses (`Option<bool>`, `Option<Vec<T>>`) happen in practice but are not promised.
- **`Vec<T>`** makes no layout guarantee about its own fields; use `into_raw_parts`/`from_raw_parts` (1.93) or `into_parts`/`from_parts` (`NonNull`, 1.99). `from_raw_parts` requires the same allocator, the *same element alignment* and exact byte capacity as the original — `Vec<u32>` → `Vec<u8>` by `from_raw_parts` is unsound because deallocation would use the wrong alignment; use `bytemuck::cast_slice` on a borrow instead.
- **`MaybeUninit<T>`** has `T`'s size, alignment and ABI. `[MaybeUninit<T>; N]` ↔ `MaybeUninit<[T; N]>` conversions are stable (1.95).
- **ZSTs**: size 0, any non-null aligned address is a valid pointer; never passed to the allocator; `Box<ZST>` holds a dangling pointer.
- `mem::offset_of!(Type, field.nested)` (nested 1.82) instead of pointer arithmetic on a null/dangling base.

## Transmute and casts

`transmute::<A, B>` is a bit copy checked only for equal size. Before using it, confirm: both layouts are *defined* (primitives, `repr(C)`, `repr(transparent)`, arrays thereof); every bit pattern of `A` you pass is valid for `B`; no padding in `A` lands on non-padding in `B`; lifetimes and provenance are not being forged. Almost always there is something better:

| Want | Use |
|---|---|
| int ↔ bytes | `to_le_bytes`/`from_ne_bytes` |
| float ↔ bits | `to_bits`/`from_bits` |
| pointer type change | `ptr.cast::<U>()`, `cast_mut()`, `cast_const()` |
| `&[T]` ↔ `&[u8]` / struct ↔ bytes | `bytemuck` (`Pod`) or `zerocopy` 0.8 (`FromBytes`, `IntoBytes`, `KnownLayout`, `Immutable`) |
| `&T` ↔ `&Wrapper<T>` | `repr(transparent)` + pointer cast, or `bytemuck::TransparentWrapper` |
| extend a lifetime | redesign — this is how use-after-free is written |
| `u8` → enum | `match`, `TryFrom`, or `num_enum`; transmute is UB for out-of-range values |
| `Vec<T>` → `Vec<U>` | `into_iter().map().collect()` (in-place when sizes match), never transmute `Vec` |
| fn pointer ↔ integer | `as usize` (lint `function_casts_as_integer`), `ptr::fn_addr_eq` for comparison |

The compiler-checked `TransmuteFrom` trait is still unstable in 1.100.

## Review checklist

For each `unsafe` block or `unsafe impl`, answer in writing:

- [ ] Which documented precondition of each unsafe operation applies, and why does it hold *for all inputs safe callers can supply*?
- [ ] Every pointer dereferenced: non-null, aligned, in bounds of one live allocation, right provenance (derived from something allowed to do this access)?
- [ ] Every value produced: valid for its type (initialized, in range, real discriminant)?
- [ ] Any `&`/`&mut` created: unique/immutable for its whole live range under *both* borrow models? Any earlier raw pointer used afterwards?
- [ ] Arithmetic on sizes/indices: overflow-checked? `len <= cap`? `isize::MAX` respected? ZST (`size_of::<T>() == 0`) handled? Alignment > 16 handled?
- [ ] Ownership: each value dropped exactly once on every path — including early return and panic?
- [ ] Which calls can run user code (`Drop`, `Clone`, `Ord`, `Hash`, `Deref`, closures, iterators, `Display`)? Is the structure consistent before each?
- [ ] Trust: does soundness rely on a safe trait impl being correct (`size_hint`, `Ord`, `ExactSizeIterator::len`, `Borrow` consistency)? If so, it is unsound.
- [ ] Lifetimes on the public signature: can a caller keep a returned reference past the data's death, or get two `&mut` to the same thing?
- [ ] `Send`/`Sync`: are the auto traits right? If manually implemented, are the bounds on `T` exactly what the access pattern requires?
- [ ] Variance of every type/lifetime parameter: intended?
- [ ] Tested under Miri with SB and TB, including the panic paths?

## Bug classes seen in the wild

| Class | How it happens | Example |
|---|---|---|
| Uninitialized buffer exposed | `set_len` then pass `&mut [u8]` to untrusted `Read` | RUSTSEC-2021-0086 |
| Missing `Send`/`Sync` bounds | `unsafe impl<T> Send for X<T> {}` without `T: Send` | RUSTSEC-2020-0070, -2025-0045 |
| Panic-safety double drop | destructor/closure panics while a value is duplicated or `len` is stale | RUSTSEC-2026-0103, -2021-0042 |
| Lifetime laundering | iterator/guard not tied to the owner's borrow | RUSTSEC-2022-0078 (bumpalo), -2022-0002 |
| Trusting a safe trait | believing `size_hint`/`len` | RUSTSEC-2021-0003 |
| Aliasing `&mut` from a safe API | disjointness check wrong | RUSTSEC-2025-0047 (slab `get_disjoint_mut`) |
| Integer overflow in capacity math | unchecked `len + extra`, `offset + len` | RUSTSEC-2026-0007, -2026-0186 |
| Unvalidated bytes | treating external bytes as a typed archive | RUSTSEC-2026-0233 (rkyv) |
| Variance hole | covariance where invariance was needed | RUSTSEC-2023-0070, -2022-0040 |
| Allocator contract | wrong alignment, null on OOM unhandled | RUSTSEC-2022-0094 |
