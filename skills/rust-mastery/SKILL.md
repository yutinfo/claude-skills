---
name: rust-mastery
description: Expert-level Rust with full command of the memory model — ownership, borrowing, lifetimes and variance, smart pointers and interior mutability, unsafe code and undefined behaviour, raw allocation and custom allocators, Drop and panic safety, Pin, Send/Sync and atomics, FFI (C, C++, Tauri, Python, Node, WASM), allocation-level performance, and no_std/embedded. Use this skill whenever the work involves Rust — writing, reviewing, refactoring, debugging or designing Rust code, fighting the borrow checker (E0499, E0502, E0597, "does not live long enough"), choosing between Box/Rc/Arc/RefCell/Mutex/arena/index designs, writing or auditing `unsafe`, building data structures, reducing allocations or memory use, leaks or use-after-free, async lifetimes, or porting C/C++/Python/TypeScript to Rust — even when the user does not say "memory" or "unsafe". Also triggers on Thai requests such as "เขียน Rust", "แก้ borrow checker", "จัดการ memory", "lifetime งง", "unsafe ปลอดภัยไหม", "ลด allocation", "memory leak".
---

# Rust Mastery

Rust has no garbage collector and no manual `free`: every byte is governed by a small set of rules about **who owns it, who may look at it, and when it dies**. Mastery is knowing those rules precisely enough to pick, for any problem, the cheapest design the compiler can *prove* correct — and, when it cannot prove it, to carry the proof yourself in `unsafe` without error.

This skill gives you the rules, a set of interchangeable designs for the problems that recur, and a verified lab of reference implementations. Reply in the user's language (Thai if they wrote Thai) and keep Rust terms, identifiers and compiler messages in English.

## Know what toolchain you are on

Your built-in knowledge of Rust is probably older than the user's compiler. Run `rustc --version` and check `edition` in `Cargo.toml` before relying on memory, then read `references/whats-new.md` if the version is ≥ 1.85 or the edition is 2024. Things that have changed and are easy to get wrong: the `Allocator` trait and `!` are stable (1.100), `&raw`, strict-provenance APIs, `unsafe extern`, `#[unsafe(no_mangle)]`, `get_disjoint_mut`, let chains, and Edition 2024 drop-order changes. When unsure whether an API exists, check `cargo doc`/docs.rs or compile a three-line probe — that is faster than debugging a hallucinated method.

## The five questions

Almost every Rust memory problem dissolves when you answer these in order. Ask them before writing code, and again when the compiler objects.

1. **Who owns it?** Exactly one owner frees it. If you cannot name the owner, the design is not finished.
2. **How long must it live?** Lexical scope → stack. Dynamic but tree-shaped → `Box`/`Vec`. Until the last user is done → `Rc`/`Arc`. Until a batch ends → arena. Forever → `static`/leak.
3. **Who needs access while it lives, and do any of them mutate?** Many readers *or* one writer at a time is free. Anything else needs interior mutability (`Cell`, `RefCell`, `Mutex`, atomics) — a deliberate, visible choice.
4. **Does it cross a boundary?** A thread (`Send`/`Sync`), an `.await` (state lives in the future), a panic (unwinding runs destructors mid-operation), or FFI (the other side knows nothing of Rust's rules).
5. **Can it move?** Everything in Rust is movable by `memcpy` unless pinned. Addresses of stack/inline data are not stable; addresses of heap data behind `Box`/`Vec` buffers are stable until reallocation.

## The escalation ladder

Solve the problem on the lowest rung that works. Each step up costs something real — runtime overhead, API complexity, or proof burden — so climbing needs a reason you can state.

| Rung | Tool | Cost | Climb when |
|---|---|---|---|
| 0 | Restructure: shorter borrows, split structs, pass fields not `&mut self`, return values instead of holding references | none | — |
| 1 | Own it: `clone`, `to_owned`, `mem::take`/`replace`, `Option::take` | a copy or a move | data is shared for longer than one scope |
| 2 | Indices/handles into a `Vec` or slot map | bounds/generation check | there are cycles, back-pointers or deletion |
| 3 | `Rc`/`Arc` (+ `Weak`), `Cell`/`RefCell`/`Mutex`/`RwLock` | refcount, runtime borrow check, possible panic/deadlock | ownership is truly shared and dynamic |
| 4 | Arena / bump allocation, existing crates (`bumpalo`, `slotmap`, `self_cell`, `pin-project-lite`) | a dependency, lifetime parameter | profiling shows allocation cost, or a crate already carries the proof |
| 5 | `unsafe` | you carry the proof, forever | none of the above meets a *measured* requirement |

Reaching for `unsafe` to silence the borrow checker is the classic failure: the checker was usually pointing at a real aliasing bug, and `unsafe` turns a compile error into undefined behaviour. Reaching for `Rc<RefCell<T>>` everywhere is the milder version: it moves the same error to runtime.

When the user wants alternatives, or the first design fights back, read `references/design-alternatives.md` — it lays out several complete, differently-shaped solutions for each recurring problem (graphs, trees with parent links, self-references, caches, observers, shared config, plugin systems, streaming parsers) with the trade-offs of each.

## Working method

**Writing new code.** Decide ownership first (question 1–2), write signatures before bodies, and let the signature say the truth: take `&str`/`&[T]`/`impl AsRef` when you only read, take `T` when you keep it, return owned values unless borrowing from an argument. Compile early and often — `cargo check` is the cheapest reviewer you have.

**Fixing a borrow-checker error.** Read the *whole* diagnostic: it names the conflicting borrows and where each is used. Then identify which of the five questions has a wrong answer in the current design; do not start by adding `.clone()` or lifetimes at random. `references/ownership-lifetimes.md` has an error-code → cause → fixes table, and covers variance, HRTB, `'static` myths and the cases the checker rejects although they are sound.

**Writing or reviewing `unsafe`.** Follow the protocol below, every time.

**Optimizing.** Measure before changing anything; an allocation count or a flamegraph, not a guess. Then work out the floor — the least the function could allocate given what its result must own — and keep going until the measurement is near it, rather than stopping at the first large improvement. `references/performance.md`.

**Verifying.** Run `scripts/verify.sh <crate-dir>` — it runs `cargo check`, clippy, tests, and (when the crate contains `unsafe` and nightly is installed) Miri under both aliasing models. State plainly in your answer what was verified and what was not.

## The unsafe protocol

`unsafe` does not switch off the rules; it switches off the *checking*. The compiler will now optimize on the assumption that you upheld every rule, so a violation may do nothing today and corrupt memory after the next compiler upgrade.

1. **Try not to.** Check std first (`split_at_mut`, `get_disjoint_mut`, `chunks_exact`, `MaybeUninit` helpers, `Cell::as_slice_of_cells`, `OnceLock`), then a vetted crate (`references/ecosystem.md`).
2. **State the invariant in one paragraph** at the top of the module: what must always be true of the fields. If you cannot write it, you cannot maintain it. Every lab module starts this way.
3. **Make the module the trust boundary.** Soundness depends on every function that can touch the private fields, not just the ones containing `unsafe`. Keep such fields private and the module small.
4. **Write a `// SAFETY:` comment on every unsafe block and a `# Safety` section on every `unsafe fn`**, saying why *this* call meets *that* function's documented preconditions. Look the preconditions up in the std docs — do not recall them.
5. **Walk the UB checklist** (`references/unsafe-ub.md`): validity of every value produced, alignment, bounds within one allocation, provenance, aliasing (`&mut` unique, `&` immutable outside `UnsafeCell`), initialization, and thread safety.
6. **Assume every call into unknown code panics.** Any `T::clone`, `T::drop`, `Ord::cmp`, closure or iterator from a generic parameter can unwind — or lie. Before each such call the data structure must be in a state where running its destructor is safe (`references/drop-panic-init.md`). Safe trait impls may be wrong (`size_hint`, `Ord`, `Hash`); wrong answers must cause at worst a wrong result, never UB.
7. **Check the auto traits.** Raw pointers make a type `!Send + !Sync`; adding `unsafe impl Send/Sync` needs bounds on `T` and a reason. `PhantomData` sets variance and drop-check — choose it deliberately.
8. **Test under Miri**, in both Stacked Borrows and Tree Borrows, with tests that exercise panics, zero-sized types, over-aligned types, empty and maximal sizes. Passing Miri proves the executions you ran were clean, nothing more.

A safe function containing `unsafe` promises that *no* safe caller can trigger UB, with any type parameters and any (even malicious) trait impls. If that promise needs a caller obligation, the function is `unsafe fn`.

## The lab

`assets/lab/` is a Cargo crate (`memlab`, edition 2024) of small, complete implementations. Every module passes `cargo test`, `clippy` with `undocumented_unsafe_blocks = deny`, and Miri under Stacked Borrows and under Tree Borrows + strict provenance with multiple seeds. Read the module that matches the task and adapt it — these are templates, not dependencies. They show the idioms current for Rust 1.100; std or a maintained crate is still the right choice in production unless the user needs to own the code.

| Module | Technique |
|---|---|
| `my_vec.rs` | Raw allocation with `Layout`, growth via `realloc`, ZSTs, over-alignment, drop glue, owning iterator, panic-safe `truncate`/`drop` |
| `arena.rs` | Chunked bump arena; provenance-preserving alignment; why `&self -> &mut T` is sound; compile-time rejection of `Drop` types |
| `linked_list.rs` | Doubly linked deque with `NonNull`; `Box::leak`/`from_raw`; `Iter`/`IterMut` variance; non-recursive drop |
| `init.rs` | `MaybeUninit` arrays with a drop guard; abort-on-unwind `replace_with`; writing into `Vec` spare capacity |
| `self_ref.rs` | A `!Unpin` self-referential struct; `Pin<Box<_>>` and stack `pin!`; re-deriving pointers after unique borrows |
| `spin_lock.rs` | `UnsafeCell` + atomic protocol + RAII guard; exact `Send`/`Sync` bounds for lock and guard |
| `my_arc.rs` | `Arc`/`Weak` from scratch; every memory ordering justified; `get_mut` without a race |
| `slots.rs` | Generational slot map in 100% safe code — the default answer for graphs |
| `ffi.rs` | C ABI: opaque handles, strings both ways, callback + `void*` trampoline for closures, panic containment |
| `tests/counting_alloc.rs` | `GlobalAlloc` wrapper that turns "must not allocate" into a test |

To check a change against the lab: `cd assets/lab && cargo test && cargo +nightly miri test`.

## Reference map

Read the file that matches the task; each is self-contained. Do not load them all.

| File | Read when |
|---|---|
| `references/ownership-lifetimes.md` | Borrow-checker errors, lifetime annotations, variance, HRTB, closures' captures, `'static`, API signature design |
| `references/design-alternatives.md` | Choosing or switching the *shape* of a solution; the user asks for another way; a design keeps fighting the checker |
| `references/unsafe-ub.md` | Any `unsafe`: the UB list, validity invariants, pointer rules, provenance, aliasing models, layout and `repr` guarantees, transmute |
| `references/drop-panic-init.md` | `Drop` order, leaks, `ManuallyDrop`, `MaybeUninit`, panic/exception safety, guards, partially initialized data |
| `references/allocation-layout.md` | `Layout`, `GlobalAlloc`, the stable `Allocator` trait, arenas, pools, custom collections, DSTs, ZSTs, niches, struct layout |
| `references/pin-async.md` | `Pin`, `Unpin`, projections, hand-written futures, what a future holds across `.await`, `Send` futures, cancellation, async lifetimes |
| `references/concurrency.md` | `Send`/`Sync`, locks, atomics and orderings, lock-free structures, memory reclamation, false sharing, scoped threads |
| `references/ffi.md` | C/C++ interop, ownership across the boundary, strings, callbacks, unwinding, Tauri commands/state/IPC, PyO3, napi-rs, WASM |
| `references/performance.md` | Finding and removing allocations, capacity reuse, small-buffer types, zero-copy parsing, cache layout, bounds checks, build profile |
| `references/embedded-no-std.md` | `no_std`, with or without `alloc`, static memory, MMIO and volatile access, interrupts, custom global allocators, stack limits |
| `references/verification.md` | Miri flags and limits, sanitizers, loom/shuttle, fuzzing, Kani, what each tool can and cannot prove |
| `references/ecosystem.md` | Which crate to use (versions checked Dec 2026), known advisories, crates that are dead or unsound |
| `references/whats-new.md` | Language/std changes from Rust 1.80 to 1.100 that affect memory code; Edition 2024 |

## Answering well

- **Lead with the diagnosis, then the fix.** Say which rule was violated ("two `&mut` to the same `Vec` are alive at line 12 and 15") before showing code. The user should be able to fix the next one alone.
- **Offer shapes, not just patches.** For non-trivial design questions give two or three genuinely different designs with their costs (copy, refcount, lifetime parameter, unsafe proof burden) and recommend one for *this* user's constraints.
- **Be exact about guarantees.** Distinguish *undefined behaviour* (never acceptable), *unspecified/implementation-defined* (don't rely on it), *safe but wrong* (logic bug, leak, deadlock, panic) and *guaranteed*. Several aliasing and validity questions are officially undecided — say so and choose the conservative reading (`references/unsafe-ub.md` marks them).
- **Compile what you claim.** If you can run code, compile every non-trivial snippet before presenting it, and run Miri on anything `unsafe`. If you could not, say "not compiled" rather than implying it works.
- **Leaks are safe, not fine.** `mem::forget`, `Rc` cycles and `Box::leak` cannot cause UB, which is exactly why no destructor may be relied on for *soundness* — but an unintended leak is still a bug to report.
- **Match the user's codebase.** Edition, MSRV, error-handling style, existing allocator and async runtime all constrain the right answer. Look before prescribing.
