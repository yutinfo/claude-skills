# Pin and async memory

Contents: [why Pin exists](#why-pin-exists) · [the guarantee](#the-pinning-guarantee) · [API](#api) · [projections](#projections-structural-pinning) · [what a future is](#what-a-future-is-in-memory) · [Send futures](#send-futures-and-await-points) · [lifetimes in async](#lifetimes-in-async-code) · [cancellation](#cancellation-is-drop) · [shared state](#shared-state-in-async) · [hand-written futures](#hand-written-futures-and-wakers) · [version notes](#version-notes)

## Why Pin exists

Every Rust value can be moved by `memcpy`, and nothing is notified. A value that contains a pointer to *itself* breaks when moved. `async fn` creates exactly such values: a local `let x = …; let r = &x; something().await; use(r)` is compiled into a struct holding both `x` and `r` across the suspension point.

`Pin<P>` wraps a pointer `P` (`&mut T`, `Box<T>`, `Rc<T>`, …) and removes the ability to get `&mut T` in safe code — the only thing you could use to move the pointee (`mem::swap`, `mem::replace`).

## The pinning guarantee

Once a `!Unpin` value has been pinned:
1. it will not be moved, and
2. its memory will not be invalidated or reused **until its destructor has run**.

Leaking a pinned value is fine (memory never reused). Violations: `mem::swap` through `get_unchecked_mut`, overwriting a pinned `Option` with `None` without dropping in place, `ManuallyDrop`ping a pinned stack slot and letting the frame return.

`Unpin` is an auto trait meaning "pinning is irrelevant for me". Almost everything is `Unpin` (`Box<T>` and `Pin<P>` always are, whatever `T` is). `!Unpin`: `async` blocks/fns' futures, types containing `PhantomPinned`, and anything containing those inline. For `T: Unpin`, `Pin<&mut T>` behaves exactly like `&mut T`.

## API

| Have | Want | How |
|---|---|---|
| `T` | pinned on heap | `Box::pin(v)` → `Pin<Box<T>>`; also `Rc::pin`, `Arc::pin` |
| `T` | pinned on stack | `let p = std::pin::pin!(v);` → `Pin<&mut T>` (cannot be returned from the function) |
| `T: Unpin`, `&mut T` | `Pin<&mut T>` | `Pin::new(&mut v)` (safe) |
| `Pin<Box<T>>` etc. | `Pin<&mut T>` | `.as_mut()` — do this every time you call a `self: Pin<&mut Self>` method, otherwise the pin is moved (consumed) |
| `Pin<&mut T>` | `Pin<&T>` | `.as_ref()` |
| `Pin<&mut T>`, `T: Unpin` | `&mut T` | `.get_mut()` or just deref |
| `Pin<&mut T>` | `&mut T` regardless | `unsafe { p.get_unchecked_mut() }` — you promise not to move out |
| `&mut T` | `Pin<&mut T>` for `!Unpin` | `unsafe { Pin::new_unchecked(r) }` — you promise the pointee never moves again and is dropped in place |
| assign a new value to pinned place | | `p.set(new)` — drops the old value in place, safe |

`Pin<&mut Self>` receivers are consumed by a call; write `self.as_mut().method()` in loops.

## Projections (structural pinning)

Going from `Pin<&mut Struct>` to a field. For each field decide once and forever:

- **Structural** (pinned when the struct is): project to `Pin<&mut Field>`. Needed for inner futures/streams you will `poll`.
- **Not structural**: project to `&mut Field`. Fine for plain data (counters, buffers, `Option<Output>`), even if the field's type is `!Unpin`, as long as nobody ever needs it pinned.

Using structural pinning obliges you to: implement `Unpin` only if all structural fields are `Unpin`; never move out of structural fields (including in `Drop`, which gets `&mut self`); ensure fields are dropped in place; not be `repr(packed)`.

Use **`pin-project-lite`** (declarative macro, no proc-macro dependency) or `pin-project` (attribute, more features) instead of writing `unsafe` projections:

```rust,ignore
pin_project_lite::pin_project! {
    pub struct Timed<F> {
        #[pin] inner: F,          // structural: Pin<&mut F>
        started: Option<Instant>, // not structural: &mut Option<Instant>
    }
}

impl<F: Future> Future for Timed<F> {
    type Output = (F::Output, Duration);
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.project();
        let start = *this.started.get_or_insert_with(Instant::now);
        this.inner.poll(cx).map(|out| (out, start.elapsed()))
    }
}
```

Manual equivalent: `unsafe { self.map_unchecked_mut(|s| &mut s.inner) }` for the structural field and `unsafe { &mut self.get_unchecked_mut().started }` for the other — never both alive from separate `get_unchecked_mut` calls on the same `Pin`.

Often simplest of all: require `F: Unpin` or store `Pin<Box<dyn Future>>` and skip projection entirely (one allocation).

Lab `self_ref.rs` shows a genuinely self-referential `!Unpin` type, including the aliasing subtlety: a self-pointer must be re-derived after any write made through `Pin<&mut Self>`.

## What a future is, in memory

- `async fn`/`async {}` compiles to an anonymous **state machine enum**: one variant per `.await`, each holding the locals alive across that suspension. Nothing runs until polled; nothing is allocated unless you box it.
- **Size** = the largest variant, and futures nest *inline*: awaiting `b()` inside `a()` embeds `b`'s future in `a`'s. A 16 KiB buffer on the stack of an inner async fn makes every enclosing future ≥ 16 KiB, and `tokio::spawn` moves that whole struct to the heap.
  - Find them: `clippy::large_futures`, `RUSTFLAGS=-Zprint-type-sizes` (nightly), `std::mem::size_of_val(&fut)`.
  - Fix them: put large buffers in a `Vec`/`Box` rather than an array; `Box::pin(inner())` at a strategic call to break the inlining; drop big locals before `.await`.
- **Recursion**: an `async fn` cannot call itself directly (infinitely sized type). Box the recursive call: `Box::pin(self.walk(child)).await`.
- **Type erasure**: `Pin<Box<dyn Future<Output = T> + Send + 'a>>` (`futures::future::BoxFuture<'a, T>`) costs one allocation and a vtable call per poll; needed for `dyn` traits, heterogeneous collections of futures, recursion.
- `async fn` in traits is stable (1.75) with static dispatch; the returned future is not `Send`-bounded by default and the trait is not dyn-compatible. For `dyn`: return a boxed future, or use the `async-trait` crate. `async_fn_in_dyn_trait` and return-type notation are still unstable in 1.100.
- A spawned task = one heap allocation containing the future, its output slot and the scheduler header. Tasks are the unit of concurrency; `join!`/`select!` multiplex futures *inside* one task with no allocation.

## Send futures and await points

A future is `Send` iff every value held across any `.await` is `Send`. Multi-threaded runtimes (`tokio::spawn`) require it.

```rust,ignore
async fn bad(state: &Mutex<Vec<u8>>) {
    let guard = state.lock().unwrap();   // std MutexGuard: !Send
    let n = guard.len();
    drop(guard);                         // not enough: `guard` is still in scope
    network_call(n).await;               // → future is !Send
}

async fn good(state: &Mutex<Vec<u8>>) {
    let snapshot = {
        let guard = state.lock().unwrap();
        guard.clone()
    };                                   // guard dropped before the await
    network_call_with(snapshot).await;
}
```

- Offenders: `Rc`, `RefCell` borrows, `std::sync::MutexGuard`, raw pointers, `Cell`-holding types, non-`Send` FFI handles.
- The analysis is by *scope*, not by last use: calling `drop(guard)` before the `.await` does **not** make the future `Send` (verified on 1.100 — the error still says "`guard` maybe used later"). End the guard's scope with an inner block `{ … }`, or do the locked work in a separate non-async function.
- Holding a `std::sync::Mutex` guard across `.await` is also a deadlock hazard even when it compiles (single-threaded runtime): the task that would unlock may never be polled.
- The error message ("future cannot be sent between threads safely … has type `X` which is not `Send` … await occurs here, with `X` maybe used later") names the exact value and await point — read it.
- Single-threaded alternative: `tokio::task::LocalSet`/`spawn_local` or a current-thread runtime allows `!Send` futures.

## Lifetimes in async code

- An `async fn f(x: &T)` returns a future that **borrows `x`**: it captures all argument lifetimes. The future must be awaited/dropped before `x` goes away.
- `spawn` needs `'static`: move owned data in (`async move`), clone `Arc`s before the block (`let db = db.clone(); tokio::spawn(async move { db.get().await })`), or use channels. Scoped async tasks cannot be made sound in general (a future can be leaked), which is why no `tokio::scope` exists; `join!`/`FuturesUnordered`/`JoinSet` within one parent future are the borrowing-friendly tools.
- `&mut self` async methods borrow `self` for as long as the future exists — two such futures cannot be `join!`ed. Split state into separately-borrowed parts, or have the method take what it needs by value.
- Self-borrows across `.await` *inside one future* are fine (that is what Pin is for). Borrowing from a future into another task is not.
- `impl Future + use<…>` (1.82) and async closures (1.85: `async |x| …`, `AsyncFn*` traits) control what the returned future captures. An async closure can lend its captures to its future; `|x| async move { … }` cannot.
- Streams of borrowed items have the lending-iterator problem; yield owned items or indices.

## Cancellation is drop

Dropping a future cancels it at whatever `.await` it was suspended on; its locals are dropped in the usual order, and **no further code in it runs**. `select!`, timeouts, and `JoinHandle::abort` all cancel this way.

- A future is *cancel-safe* if dropping it between polls loses nothing. `recv()` on a channel usually is; "read N bytes then parse" holding a partial buffer in a local is not — keep partial progress in a struct that outlives the future (`&mut self` state), not in locals.
- Cleanup that must happen goes in a `Drop` impl (sync only — there is no async drop in 1.100). For async cleanup, spawn a task from `Drop`, or use an explicit `shutdown().await` plus a `Drop` fallback.
- A lock guard dropped by cancellation releases normally (no poisoning) — but an invariant the task was half-way through restoring stays broken. Make multi-step updates atomic from the data's point of view (compute then swap).
- Dropping a `JoinHandle` detaches the task; it does not cancel it. `JoinSet`/`AbortOnDropHandle`-style wrappers give structured cancellation.

## Shared state in async

| Tool | Use when |
|---|---|
| `std::sync::Mutex` / `parking_lot::Mutex` | critical section is short and contains no `.await` — the default, and faster than an async mutex |
| `tokio::sync::Mutex` | the guard must be held across `.await` (e.g. exclusive use of a connection) |
| `tokio::sync::RwLock`, `Semaphore`, `Notify` | async coordination |
| `mpsc`/`oneshot`/`watch`/`broadcast` channels | actor-style ownership; `watch` for "latest value" config |
| `Arc<T>` immutable / `ArcSwap` | read-mostly data |
| `tokio::task::spawn_blocking` | CPU-heavy or blocking work; needs `'static + Send` closure |

Backpressure is a memory-management issue: an unbounded channel or `FuturesUnordered` fed faster than it drains is a leak. Prefer bounded channels and `Semaphore`-limited concurrency.

## Hand-written futures and wakers

- `poll(self: Pin<&mut Self>, cx) -> Poll<Output>`: return `Pending` **only** after arranging for `cx.waker()` to be woken (store a clone; update it if `!waker.will_wake(cx.waker())`). Returning `Pending` without registering = task hangs forever. Polling again after `Ready` may panic — wrap in `Fuse`/`Option` if needed.
- `Waker` is a `(data pointer, vtable)` pair — `RawWaker` — with manual `clone`/`wake`/`wake_by_ref`/`drop`. Implement `std::task::Wake` for an `Arc<T>` instead and call `Waker::from(arc)`; no unsafe needed. `Waker::noop()` exists for tests.
- A minimal `block_on`: pin the future with `pin!`, build a waker that unparks the current thread, loop `poll` / `thread::park()`.
- Intrusive wait-lists (how `tokio::sync` primitives avoid allocation) store a node *inside the pinned future* and link it into the primitive's list; `Drop` unlinks it. This is exactly what the pin drop guarantee exists for, and it is expert-level unsafe — reuse `tokio::sync::Notify`/`event-listener` rather than write one.

## Version notes

- 1.85: async closures. 1.87: `use<..>` in trait RPIT. 1.97: `pin!` no longer deref-coerces its argument (`pin!(x)` with `x: &mut T` gives `Pin<&mut &mut T>`). 1.99: `Pin::new_unchecked` safety docs adjusted — re-read them before relying on memory.
- Unstable as of 1.100: `async Drop`, `gen` blocks, `&pin mut` references / `pin_ergonomics` (incl. `Drop::pin_drop`), reborrow traits, field projections, coroutines.
