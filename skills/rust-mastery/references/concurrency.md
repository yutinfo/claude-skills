# Concurrency and shared memory

Contents: [Send and Sync](#send-and-sync) · [choosing a primitive](#choosing-a-primitive) · [locks](#locks) · [atomics](#atomics-and-memory-ordering) · [lock-free](#lock-free-structures) · [reclamation](#memory-reclamation) · [false sharing](#false-sharing-and-layout) · [threads and scopes](#threads-scopes-and-thread-locals) · [testing](#testing-concurrent-code)

## Send and Sync

- `T: Send` — ownership of a `T` may move to another thread.
- `T: Sync` — `&T` may be shared between threads. Definition: `T: Sync` ⇔ `&T: Send`.

Both are auto traits: a struct has them iff all fields do. They are `unsafe` to implement by hand because the compiler takes your word.

| Type | Send | Sync | Why |
|---|---|---|---|
| `i32`, `String`, `Vec<T: Send>` | ✔ | ✔ | no shared mutation |
| `&T` | if `T: Sync` | if `T: Sync` | |
| `&mut T` | if `T: Send` | if `T: Sync` | |
| `*const T`, `*mut T`, `NonNull<T>` | ✘ | ✘ | a lint, not a fact: forces you to decide |
| `Cell<T>`, `RefCell<T>`, `UnsafeCell<T>` | if `T: Send` | ✘ | unsynchronized interior mutation |
| `Rc<T>` | ✘ | ✘ | non-atomic refcount |
| `Arc<T>` | if `T: Send + Sync` | if `T: Send + Sync` | shares `&T` and may drop `T` on any thread |
| `Mutex<T>` | if `T: Send` | if `T: Send` | serializes access; `T: Sync` not needed |
| `RwLock<T>` | if `T: Send` | if `T: Send + Sync` | readers share `&T` concurrently |
| `MutexGuard<'_, T>` | ✘ | if `T: Sync` | must unlock on the locking thread |
| `mpsc::Sender<T>` | if `T: Send` | if `T: Send` | |
| `OnceLock<T>` | if `T: Send` | if `T: Send + Sync` | |

Writing `unsafe impl Send/Sync` — derive the bounds from what the API lets threads *do*:
- Does `&Self` let another thread get `&T`? → `Sync` needs `T: Sync`.
- Does `&Self` let another thread get `&mut T` or take/replace a `T`? → `Sync` needs `T: Send`.
- Can the value be dropped (dropping `T`) on a different thread? → `Send` needs `T: Send`.
- Is there thread-affine state (TLS, an OS handle bound to its thread, a `!Send` guard)? → not `Send`, full stop.

Labs: `spin_lock.rs` (lock needs only `T: Send`; guard needs a manual `Sync` because the auto impl is *too permissive*), `my_arc.rs` (both bounds for both traits). An unbounded `unsafe impl<T> Send for X<T> {}` is the single most common soundness bug in published crates.

To opt *out*: add a `PhantomData<*const ()>` field (`!Send + !Sync`) or `PhantomData<Cell<()>>` (`!Sync` only).

## Choosing a primitive

| Situation | Use |
|---|---|
| Counter, flag, id generator, statistics | atomics |
| Short critical section over a struct | `Mutex<T>` |
| Many readers, rare writers, non-trivial read work | `RwLock<T>`; if writes replace the whole value → `ArcSwap` |
| Initialize once, read forever | `OnceLock<T>`, `LazyLock<T>` |
| Hand work/results between threads | channels (`std::sync::mpsc`, `crossbeam-channel`, `flume`) |
| Parallel loop over a collection | `rayon` (`par_iter`) or `thread::scope` + `chunks_mut` |
| Wait for a condition | `Condvar` + `Mutex` (always loop on the predicate), `Barrier`, `thread::park` |
| Concurrent map | `Mutex<HashMap>` first; `dashmap`/`papaya` when contention is measured |
| Per-thread scratch state | `thread_local!` |
| Lock-free queue/stack/deque | `crossbeam-queue`, `crossbeam-deque` — do not write your own without the sections below |

## Locks

- `std::sync::Mutex` is futex-based, one byte + data, `const fn new`, and **poisons** if a holder panics (`lock()` returns `Err`; `.unwrap()` propagates, `into_inner()` on the error recovers the guard). `parking_lot` (0.13: MSRV 1.95, no poisoning, const `new`, `RecursiveRwLock` split out) adds fairness options, upgradable reads, `try_lock_for`, deadlock detection feature.
- The guard *is* the borrow: data is only reachable through it, and unlock happens in `Drop`. `RwLockWriteGuard::downgrade` (1.92) converts atomically to a read guard. `MappedMutexGuard` (parking_lot) narrows to a field.
- **Deadlock rules**: fixed global lock order; never call unknown code (callbacks, `Drop` of user types, logging that locks) while holding a lock; never lock the same non-reentrant mutex twice on one thread (`if let Some(x) = m.lock().unwrap().get(k) { m.lock() … }` — the scrutinee temporary keeps the first guard alive); prefer scoping guards in `{ }`.
- `RwLock` is not automatically faster: readers still write the lock word (cache-line bouncing). Under writer preference a recursive read can deadlock.
- Granularity: one lock around a consistent unit of state. Splitting one struct into several locks invites lock-order bugs and torn invariants.
- `Mutex<()>` guarding external data loses the compiler's help; put the data inside the mutex.

## Atomics and memory ordering

Rust uses the C++20 memory model. An atomic operation is indivisible; the *ordering* argument says what else it synchronizes.

| Ordering | Guarantees | Use for |
|---|---|---|
| `Relaxed` | only atomicity of this variable; a consistent total modification order per variable | counters, statistics, id allocation, flags polled in a loop where staleness is fine, refcount *increment* |
| `Release` (store side) / `Acquire` (load side) | everything the releasing thread did before the store **happens-before** everything after the acquiring load that read it | publishing data: unlock/lock, "initialized" flags, refcount *decrement*, handing off a pointer |
| `AcqRel` | both, for read-modify-write ops | `swap`/`fetch_*`/`compare_exchange` that both consume and publish |
| `SeqCst` | additionally one global order of all `SeqCst` operations | store-then-load-other-variable patterns (Dekker/Peterson-style flags); when in doubt *and* not hot |

How to choose: ask "does the thread that reads this value then go on to access **other memory** that the writer prepared?" If yes, the write must be `Release` and the read `Acquire`. If the atomic's own value is all that matters, `Relaxed`. `SeqCst` is needed only when correctness depends on the relative order of operations on *different* atomics as seen by different threads. `SeqCst` everywhere is a legitimate conservative default — correctness first, then relax with proof and loom.

- `compare_exchange(current, new, success, failure)`: failure ordering applies to the load when the comparison fails (commonly `Relaxed` or `Acquire`). `compare_exchange_weak` may fail spuriously — use it in retry loops (cheaper on ARM), the strong form for one-shot attempts. `fetch_update`/`update`/`try_update` (1.95) wrap the loop.
- A **data race** — two unsynchronized accesses to the same non-atomic memory, at least one a write — is UB. A **race condition** — an interleaving giving a wrong answer — is a logic bug; atomics and locks do not prevent those.
- `Relaxed` does not mean "may read garbage": every load returns some value actually stored. It means no ordering relative to other memory.
- ABA: a CAS that sees pointer `A`, sleeps, and sees `A` again cannot tell the node was freed and reallocated in between. Mitigate with tagged pointers/generation counters (`AtomicPtr::map_addr`-style tagging; 1.91 `fetch_ptr_add`/`fetch_or`), or a reclamation scheme that prevents reuse.
- `AtomicPtr<T>` keeps provenance; an `AtomicUsize` holding an address loses it (see `unsafe-ub.md`).
- 64-bit atomics are missing on some 32-bit targets, and all atomics' CAS on `thumbv6m`: gate with `#[cfg(target_has_atomic = "64")]` or use `portable-atomic`.
- `atomic::fence(Acquire)` after a `Release` `fetch_sub` returning 1 is the standard `Arc::drop` idiom (lab `my_arc.rs`); note TSan does not understand `fence`.
- `std::hint::spin_loop()` in spin-waits; bound the spin and fall back to parking — unbounded spinning under preemption is pathological.

Reference orderings (memorize the reasoning, not the table): spin lock acquire = `Acquire` CAS, release = `Release` store; `Arc` clone = `Relaxed`, drop = `Release` + `Acquire` fence before freeing; `Weak::upgrade` = CAS loop that never goes 0→1; one-time init flag = `Release` store after writing the data, `Acquire` load before reading it; stop flag = `Relaxed`.

## Lock-free structures

Before writing one: a `Mutex` with a short critical section is usually within a small factor, and is correct. Lock-free buys progress guarantees (no thread holds everyone up if descheduled) and scalability on read-heavy paths, at the price of the hardest code in this skill.

Rules that keep it sound:
1. Shared nodes are reached only through atomics; a node is **immutable once published**, except for its own atomic fields.
2. Publish with `Release` (or stronger) after the node is fully initialized; readers load with `Acquire`.
3. Never create `&mut` to a node that other threads might reach.
4. A removed node cannot be freed while another thread might still hold a pointer loaded before the removal — that is the reclamation problem.
5. Prove progress and linearizability on paper; then model-check with loom.

Sound simple cases: write-once publication (`OnceLock`, `AtomicPtr` set once and never freed until `Drop` with `&mut self`), SPSC ring buffers (one writer per index, `Release`/`Acquire` on head/tail), append-only structures that free everything in `Drop`.

## Memory reclamation

| Scheme | Idea | Trade-off | Crate |
|---|---|---|---|
| **Reference counting** | each reader holds an `Arc` | counter contention on every read; an `Arc` load-then-increment is itself racy without help | `arc-swap` solves the load race |
| **Epoch-based (EBR)** | readers "pin" an epoch; garbage freed after all pinned readers move on | very cheap reads; one stalled pinned thread delays *all* frees (unbounded memory) | `crossbeam-epoch` (`pin()`, `Atomic<T>`, `Guard::defer_destroy`) |
| **Hazard pointers** | reader announces each pointer it uses; frees skip announced ones | bounded garbage; per-access store + validation | `haphazard` |
| **Hyaline / batch refcount** | hybrid, robust to stalls | newer | `seize` (`Collector`, `enter()`, `protect`, `retire`) — used by `papaya` |
| **RCU-style snapshot** | readers get a consistent `Arc<T>`; writers copy-modify-swap | whole-value copies on write | `arc-swap::ArcSwap::rcu` |
| **Never free / leak / arena** | free only at shutdown | trivially safe; grows | fine for intern tables, type registries |
| **Quiescent points** | free when the program knows no reader is active (frame boundary, `&mut self`) | needs a natural quiescent point | hand-rolled, simple |

Application-level default: `ArcSwap` or `RwLock<Arc<T>>` for "readers need a consistent snapshot".

## False sharing and layout

Two atomics written by different threads on the same cache line bounce the line between cores even though they are logically independent.

- Separate them: `crossbeam_utils::CachePadded<T>` or `#[repr(align(64))]` (128 on aarch64 Apple). Put read-mostly fields together and away from hot-written ones.
- Per-thread counters summed on read beat one shared atomic under heavy write load.
- Sharded locks (`[Mutex<T>; N]` indexed by hash) reduce contention; pad the shards.
- `Arc::clone` on a hot path is a shared write to one cache line: pass `&T`/`&Arc<T>` down instead of cloning per call; clone once per task.

## Threads, scopes and thread-locals

- `thread::spawn` needs `F: Send + 'static`. `JoinHandle::join` returns `Err` with the panic payload if the thread panicked.
- `thread::scope(|s| { s.spawn(|| …); })` lets threads **borrow from the stack**: all are joined before `scope` returns, enforced by the closure shape (not a guard that could be leaked). The right tool for parallelizing over `&mut [T]` chunks without `Arc`.
- `rayon`: `par_iter`, `par_chunks_mut`, `join`, `scope` — work-stealing pool; closures must be `Send + Sync` and should not block on the pool from within the pool.
- `thread_local!`: lazily initialized per thread; destructors run at thread exit in unspecified order (and may not run on the main thread or on `abort`); accessing a TLS value during its own destruction panics — use `try_with`. `const { … }` initializers avoid the lazy-init check. `LocalKey<Cell<T>>::update` (1.99).
- `static` shared state must be `Sync`: `static COUNTER: AtomicU64`, `static CACHE: Mutex<Vec<_>> = Mutex::new(Vec::new())` (const constructors), `static CFG: OnceLock<Config>`, `static RE: LazyLock<Regex>`. `static mut` is effectively deprecated (references to it are denied in edition 2024).

## Testing concurrent code

See `verification.md` for commands. In short: Miri (`-Zmiri-many-seeds`) explores some interleavings and catches data races and UB in the ones it runs; **loom** exhaustively explores interleavings *and weak-memory orderings* of small models (swap `std::sync` for `loom::sync` under `cfg(loom)`); **shuttle** randomizes schedules for larger tests; TSan catches races in real executions including FFI. A stress test that passes proves almost nothing about orderings on x86, whose strong memory model hides most `Relaxed` bugs — test on ARM or with loom.
