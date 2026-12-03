# Design alternatives

For each recurring problem: several complete designs with different shapes, what each costs, and when to choose it. Use this to offer real options instead of one patch, and to switch shape when a design keeps fighting the borrow checker.

Contents: [how to choose](#how-to-choose) · [shared ownership cheat sheet](#shared-ownership-cheat-sheet) · [graphs](#1-graphs-and-cyclic-structures) · [trees with parent links](#2-trees-with-parent-links) · [self-references](#3-a-struct-that-borrows-from-itself) · [mutating while iterating](#4-mutating-a-collection-while-walking-it) · [shared mutable state](#5-shared-mutable-state) · [caches](#6-caches-and-memoization) · [observers](#7-callbacks-observers-event-buses) · [polymorphism](#8-heterogeneous-collections-and-plugins) · [maybe-owned data](#9-sometimes-borrowed-sometimes-owned) · [builders and state machines](#10-builders-and-state-machines) · [porting](#11-porting-from-gc-or-manual-memory-languages)

## How to choose

Rank the user's actual constraints, then pick:

| Constraint that dominates | Favour |
|---|---|
| Simplicity, team unfamiliar with Rust | Owned data + clones, indices, `Arc<Mutex<_>>` |
| Throughput / allocation count | Arenas, indices into `Vec`, borrowed views, small-buffer types |
| Latency predictability | Pre-allocation, pools, no refcount churn, no locks on hot path |
| API ergonomics for callers | Owned types, `Arc` handles (`Clone` + `'static`), no lifetime parameters |
| Zero `unsafe` policy | Indices, `Rc`/`Weak`, `self_cell`, `get_disjoint_mut` |
| Deletion with stable identities | Generational slot map |
| Everything dies together | Arena with one lifetime |

A lifetime parameter on a long-lived type is a cost paid by every user of that type. An `Arc` is a cost paid at clone/drop. An index is a cost paid at each access and in lost type-level guarantees. None is free; name the cost when recommending.

## Shared ownership cheat sheet

| Need | Single-threaded | Multi-threaded |
|---|---|---|
| Unique heap ownership | `Box<T>` | `Box<T>` |
| Shared, immutable | `Rc<T>` | `Arc<T>` |
| Shared, replace whole value (`Copy`/small) | `Rc<Cell<T>>` | `Arc<AtomicU64>` etc. |
| Shared, mutate in place | `Rc<RefCell<T>>` | `Arc<Mutex<T>>` / `Arc<RwLock<T>>` |
| Shared, read-mostly, swap whole value | `Rc<RefCell<Rc<T>>>` | `arc_swap::ArcSwap<T>` |
| Lazy one-time init | `OnceCell`, `LazyCell` | `OnceLock`, `LazyLock` |
| Clone-on-write | `Rc::make_mut` | `Arc::make_mut` |
| Non-owning back-pointer | `rc::Weak<T>` | `sync::Weak<T>` |
| Cheap immutable string/slice sharing | `Rc<str>`, `Rc<[T]>` | `Arc<str>`, `Arc<[T]>` (one allocation, 16-byte handle, no capacity word) |

`RefCell` panics on a conflicting borrow; `Mutex` deadlocks (std) on re-entrant lock. Both are the borrow checker's rule enforced at runtime — keep the borrow/guard scopes tiny and never hold one across a call into unknown code or an `.await`.

## 1. Graphs and cyclic structures

**A. Indices into a `Vec` (default).** Nodes in `Vec<Node>`, edges as `usize`/newtype ids.
- ✔ No lifetimes, no unsafe, cache-friendly, trivially serializable, `Send`.
- ✘ No deletion without tombstones; an index can be used with the wrong graph or after removal (logic bug, not UB).

**B. Generational slot map** (`slotmap` crate, or `assets/lab/src/slots.rs`). Like A, plus safe deletion: stale keys return `None`.
- ✔ Deletion, stable handles, still safe.
- ✘ Generation check per access; 8-byte keys.

**C. Arena + references** (`bumpalo`, `typed-arena`, lab `arena.rs`). Nodes are `&'a Node<'a>`, mutable edges in `Cell<Option<&'a Node<'a>>>` / `RefCell<Vec<&'a Node<'a>>>`.
- ✔ Real pointers, no index checks, bulk free, cycles are fine.
- ✘ `'a` infects every type; no individual frees; nodes are effectively `!Send` across the arena's lifetime; bump arenas do not run `Drop`.

**D. `Rc<RefCell<Node>>` + `Weak`.** Strong edges form a DAG/tree; anything that could close a cycle is `Weak`.
- ✔ Nodes freed individually and automatically; familiar to GC-language users.
- ✘ Refcount traffic, runtime borrow panics, leaks if a strong cycle slips in, verbose (`node.borrow().next.as_ref().unwrap().borrow()`), `!Send` (use `Arc<Mutex<_>>` across threads at more cost).

**E. Adjacency in a separate structure.** Nodes in a `Vec`/map; edges in `HashMap<NodeId, Vec<NodeId>>` or a `petgraph` graph.
- ✔ Algorithms for free, clean separation.
- ✘ Dependency; indirection for neighbour lookup.

**F. Raw pointers / intrusive** (lab `linked_list.rs`). Only when A–E fail a measured requirement (intrusive lists in an allocator, lock-free structures).

Recommendation order for typical application code: A → B → E → D → C → F.

## 2. Trees with parent links

- **Don't store the parent.** Pass it down during traversal (recursion argument or an explicit stack of ancestors). Removes the cycle entirely; right more often than people expect.
- **Ids:** `struct Node { parent: Option<NodeId>, children: Vec<NodeId> }` in a `Vec`/slot map (design A/B).
- **`Rc` down, `Weak` up:** `children: RefCell<Vec<Rc<Node>>>`, `parent: RefCell<Weak<Node>>`. Build with `Rc::new_cyclic(|weak_self| …)` when a child must know its parent at construction.
- **Owned tree + zipper/cursor:** `Box<Node>` children; navigation keeps a path stack. Good for editors and persistent structures.
- **Arena references** when the tree is built once and then read (ASTs): `&'a Node<'a>` with `Cell<Option<&'a Node<'a>>>` parent.

## 3. A struct that borrows from itself

"Owner + something borrowing from it in one struct" (`String` + `&str` slices, `Vec<u8>` + parsed view, `Mmap` + index, library handle + symbol).

1. **Split it** — keep the owner outside and pass a borrowing view: `struct Doc { text: String }` and `struct Parsed<'a> { tokens: Vec<&'a str> }`. Cheapest and most flexible; costs a lifetime parameter.
2. **Store offsets, not references** — `Vec<Range<usize>>` into `text`; re-slice on access. Safe, movable, serializable; tiny re-slice cost.
3. **Share the owner** — `Arc<str>` in both, or `bytes::Bytes` slices (refcounted sub-slices) — each piece is self-sufficient.
4. **`self_cell`** (maintained, declarative, no proc-macro) or `ouroboros` (more features; no release since Jan 2025) or `yoke` (ICU4X; `Yoke<Y, C>`) — a crate carries the unsafe proof. Use these, not `owning_ref` (unsound, unfixable) or `rental` (dead).
5. **`Pin` + raw pointer** (lab `self_ref.rs`) only when the pointee is *inline* in the struct and you need it movable-never. If the pointee is on the heap (inside a `String`/`Vec`/`Box` field), moving the struct does not move the bytes, and the real danger is instead *mutating the owner* (reallocation) or *drop order* — a raw pointer plus making the owner field immutable and declared **after** the dependent field (fields drop in declaration order) is what the crates above do internally.
6. **Leak it** — `Box::leak` the owner to get `&'static`; legitimate for process-lifetime data (CLI args, config).

## 4. Mutating a collection while walking it

| Goal | Idiom |
|---|---|
| Remove matching | `retain` / `retain_mut`; `extract_if(.., pred)` (1.87) to get the removed ones; `drain(..)`; for maps `retain`/`extract_if` |
| Update in place | `iter_mut()`; `for i in 0..v.len()` with indexing |
| Append while iterating | iterate `0..v.len()` by index, or push into a second `Vec` and `append` after; worklist: `while let Some(x) = stack.pop()` |
| Need two elements | `get_disjoint_mut([i, j])`, `split_at_mut`, `swap` |
| Read some, write others | collect the read data (or indices) first, then mutate |
| Insert-or-update in map | `entry(k).or_insert_with(..)`, `and_modify(..)` |
| Take ownership of the old state to compute the new | `let old = mem::take(&mut self.state); self.state = step(old);` |

## 5. Shared mutable state

- **Don't share: pass `&mut` down.** A single owner (e.g. `App`) lending `&mut Ctx` to each subsystem call is the fastest and simplest; works whenever calls are sequential.
- **Message passing / actor.** One task owns the state; others send commands over a channel and get replies. No locks, natural back-pressure, easy to reason about; adds latency and boilerplate.
- **`Arc<Mutex<T>>` / `RwLock`.** Simple and correct. Keep critical sections short; lock ordering documented; `std::sync::Mutex` is fine in async code if never held across `.await`, otherwise `tokio::sync::Mutex`.
- **Sharded / concurrent maps** (`dashmap`, `papaya`) when one lock is measured contention.
- **Snapshot swap** (`ArcSwap<Config>`): readers `load()` an `Arc` without blocking; writers build a new value and `store` it. Ideal for config and routing tables.
- **Atomics** for counters and flags. See `concurrency.md`.
- **Thread-local / per-core state** merged periodically, when even atomics contend.

## 6. Caches and memoization

- `HashMap<K, V>` behind `&mut self` — simplest; returns `&V` tied to `&mut self` (blocks other calls).
- Return `V: Clone` or `Arc<V>` so the caller is not tied to the cache borrow — usually the right API.
- `RefCell<HashMap<..>>` / `Mutex<HashMap<..>>` for a `&self` API; never return a reference from inside the guard — return a clone/`Arc`.
- Append-only cache returning `&V` from `&self`: `elsa::FrozenMap` or `OnceLock`-per-slot — sound because entries are boxed and never removed.
- `OnceLock<T>` / `LazyLock<T>` for a single computed value.

## 7. Callbacks, observers, event buses

- **Return events instead of calling back.** `fn update(&mut self) -> Vec<Event>`; the caller dispatches. Eliminates most borrow tangles.
- `Vec<Box<dyn FnMut(&Event)>>` owned by the subject; callbacks capture their own state by `Rc<RefCell<_>>`/`Arc<Mutex<_>>` or channel sender.
- `Weak<dyn Observer>` list; prune on failed `upgrade`. Avoids subject keeping observers alive.
- Channels (`std::sync::mpsc`, `crossbeam-channel`, `tokio::sync::broadcast`) — decouples lifetimes completely.
- Re-entrancy trap: a callback that calls back into the subject while it is mutably borrowed. Fix by queuing (collect then dispatch) or by taking the handler list out with `mem::take` during dispatch.

## 8. Heterogeneous collections and plugins

| Design | Dispatch | Allocation | Open to new types | Notes |
|---|---|---|---|---|
| `enum` | static (`match`) | inline | no | Fastest, exhaustive; size = largest variant (box the big ones) |
| Generics `T: Trait` | static | inline | yes | Monomorphized; one concrete type per collection |
| `Box<dyn Trait>` | vtable | one per item | yes | Needs dyn-compatible trait |
| `&dyn Trait` | vtable | none | yes | Borrowed, short-lived |
| `Vec<A>` + `Vec<B>` per type (ECS-style) | static | dense | per type | Best cache behaviour |
| `Rc<dyn Trait>` / `Arc<dyn Trait + Send + Sync>` | vtable | shared | yes | Shared plugins/services |

Trait-object upcasting (`&dyn Sub` → `&dyn Super`) is stable since 1.86. `Any` + `downcast_ref` for type-erased maps.

## 9. Sometimes borrowed, sometimes owned

- `Cow<'a, str>` / `Cow<'a, [T]>` — borrow when unchanged, allocate only on modification (`to_mut`, `into_owned`).
- `impl Into<String>` / `impl AsRef<str>` parameters — caller chooses.
- `Arc<str>` — clone is a refcount bump; good when many owners keep the same text.
- Generic over ownership: `struct Config<S: AsRef<str>>` or `B: Borrow<T>`; `Rc`/`Arc`/`Box`/`&T` all work.
- Deserialization: `#[serde(borrow)] &'de str` / `Cow<'de, str>` for zero-copy; owned `String` when the buffer does not outlive the value.

## 10. Builders and state machines

- **Typestate**: encode states as types so invalid transitions do not compile — `Conn<Closed>` → `connect(self) -> Conn<Open>`. Consuming `self` makes "use after close" a move error.
- **Enum state + `mem::replace`**: `self.state = match mem::replace(&mut self.state, State::Poisoned) { State::A(x) => State::B(f(x)), s => s };` — lets a transition consume data owned by the old state.
- **Builder**: by-value (`fn name(mut self, ..) -> Self`) chains nicely and allows a consuming `build(self)`; by-`&mut` suits conditional configuration.
- **RAII guards**: acquire in `new`, release in `Drop`; `mem::DropGuard` (1.100) or the `scopeguard` crate for ad-hoc cleanup. Remember leaks are safe, so soundness must not depend on the guard running.

## 11. Porting from GC or manual-memory languages

| Source idiom | Don't transliterate to | Prefer |
|---|---|---|
| Object graph with back-pointers (Java/TS/Python) | `Rc<RefCell<_>>` everywhere | Ids + central store; pass context down |
| Class hierarchy | `Deref` chains, trait-object trees | Composition; `enum` of variants; small traits |
| Nullable reference | raw pointers, sentinel values | `Option<&T>` / `Option<Box<T>>` (no size cost — niche) |
| C `struct` with owning `T*` + length | `*mut T` fields | `Vec<T>` / `Box<[T]>`; convert at the FFI edge only |
| C intrusive list | hand-rolled unsafe list | `VecDeque`, `slotmap`, or `intrusive-collections` |
| C++ `shared_ptr` + `weak_ptr` | — | `Arc` + `Weak` (same semantics; `Rc` if single-threaded) |
| C++ move ctor / self-referential object | assuming addresses are stable | `Pin`, or redesign with indices |
| Exceptions for control flow | `panic!` + `catch_unwind` | `Result` + `?` |
| Global mutable singletons | `static mut` | `OnceLock`/`LazyLock` + `Mutex`/atomics; or pass a context |
| Async callbacks capturing `this` | borrowed `&self` in spawned tasks | `Arc<Self>` receiver, or channels |
