# Ecosystem guide for memory-related work

Versions, dates and advisories were checked against crates.io and the RustSec database on **2026-12-02**. Crate APIs move: confirm signatures on docs.rs for the version in the project's `Cargo.lock` before writing code against them, and run `cargo audit` on any project you touch. "Min" = the lowest version free of known soundness advisories.

Contents: [std first](#std-first) · [arenas and handles](#arenas-and-handles) · [allocators and profiling](#allocators-and-profiling) · [small collections and strings](#small-collections-and-strings) · [zero-copy](#zero-copy-and-byte-casting) · [self-reference and pinning](#self-reference-and-pinning) · [concurrency](#concurrency) · [cycles/GC](#cycles-and-gc) · [FFI](#ffi) · [embedded](#embedded) · [verification](#verification) · [avoid](#do-not-use) · [reading](#further-reading)

## std first

Things that used to need a crate and no longer do:

| Was | Now in std |
|---|---|
| `lazy_static`, `once_cell::sync::Lazy` | `LazyLock`, `OnceLock`, `LazyCell`, `OnceCell` (1.70/1.80) |
| `crossbeam::scope` | `std::thread::scope` (1.63) |
| `memoffset` | `mem::offset_of!` (1.77; nested 1.82) |
| `matches`, `assert_matches` | `matches!`, `assert_matches!` (1.96) |
| `allocator-api2` | `std::alloc::Allocator` for `Box`/`Vec` (1.100) — the crate is still needed for other collections and older MSRV |
| `scopeguard` (simple cases) | `mem::DropGuard` (1.100) |
| `cfg-if` | `cfg_select!` (1.95) |
| `pin-utils::pin_mut!` | `std::pin::pin!` (1.68) |
| `array-init` | `array::from_fn` |
| hand-rolled disjoint borrows | `get_disjoint_mut` (1.86) |
| `ptr` ↔ `usize` casts | strict provenance APIs (1.84) |

## Arenas and handles

| Crate | Version | Use | Notes |
|---|---|---|---|
| `bumpalo` | 3.20 (min 3.11.1) | Bump arena; `Bump::new()`, `alloc(v) -> &mut T`, `collections::{Vec, String}` | No `Drop` unless `bumpalo::boxed::Box`. Past UAF in `Vec::into_iter` (RUSTSEC-2022-0078) |
| `bump-scope` | 2.4 (MSRV 1.85) | Bump arena with scopes/checkpoints; `alloc` returns `BumpBox<T>` that runs `Drop` | |
| `typed-arena` | 2.0.2 | One type per arena, runs `Drop` | Stable, dormant |
| `slotmap` | 1.1 | Generational handles; `SlotMap`, `SecondaryMap`, `new_key_type!` | Default choice for graphs/entities |
| `slab` | 0.4.12 (≠ 0.4.10) | Reusable `usize` slots | Not generational (ABA on reuse). 0.4.10 had OOB in `get_disjoint_mut` |
| `id-arena` | 2.3 | Typed ids, no deletion | |
| `thunderdome` | 0.6.1 | Generational arena | No release since 2023 |
| `petgraph` | — | Graph data structures + algorithms | |

## Allocators and profiling

| Crate / tool | Version | Notes |
|---|---|---|
| `mimalloc` | 0.1.52 (min 0.1.39) | `#[global_allocator] static G: mimalloc::MiMalloc = mimalloc::MiMalloc;` |
| `tikv-jemallocator` | 0.7 | `tikv_jemallocator::Jemalloc`; stats/profiling via `tikv-jemalloc-ctl` |
| `snmalloc-rs` | 0.7 | `snmalloc_rs::SnMalloc` |
| `dhat` | 0.3.3 | Heap profiler as a global allocator: `static A: dhat::Alloc`, `let _p = dhat::Profiler::new_heap();`. Dormant but works |
| heaptrack | 1.5 (KDE tool, not a crate) | Linux heap profiler, no code changes |
| `cargo-show-asm` | 0.2 | `cargo asm path::to::fn` |
| `cargo-bloat` | 0.12 | Binary size by function/crate |
| `stats_alloc`, `tracking-allocator`, `cap` | dormant | A 40-line counting allocator (lab `tests/counting_alloc.rs`) is usually enough |
| `criterion`, `divan`, `iai-callgrind` | — | Benchmarks |
| `samply`, `cargo-flamegraph` | — | CPU profiling |

Unmaintained: `bytehound` (last release 2022).

## Small collections and strings

| Crate | Version | Notes |
|---|---|---|
| `smallvec` | 1.16 (2.0 is rc only) | `SmallVec<[T; N]>`; stay on 1.x in production. 2.x uses `SmallVec<T, N>` |
| `arrayvec` | 0.7.9 | Fixed capacity, no heap: `ArrayVec<T, N>`, `ArrayString<N>` |
| `tinyvec` | 1.13 | 100 % safe code; requires `T: Default` |
| `heapless` | **≥ 0.9.4** (MSRV 1.88) | `no_std` fixed-capacity collections. Nine soundness advisories (RUSTSEC-2026-0574…0582) fixed in 0.9.4 |
| `thin-vec` | ≥ 0.2.16 (now 0.2.21) | 8-byte handle. RUSTSEC-2026-0103: double free when an element's `Drop` panics |
| `compact_str` | 0.10 | 24-byte string, ≤ 24 bytes inline, mutable |
| `smol_str` | 0.3 | Immutable, O(1) clone, inline small strings |
| `ecow` | 0.3 | `EcoString`/`EcoVec`: clone-on-write, 16 bytes |
| `bytes` | ≥ 1.11.1 (now 1.12) | `Bytes`/`BytesMut` refcounted buffers. RUSTSEC-2026-0007: overflow in `BytesMut::reserve` |
| `triomphe` | 0.1.17 | `Arc` without weak count, `ThinArc`, `ArcBorrow` |
| `indexmap`, `hashbrown`, `rustc-hash`, `ahash`, `foldhash` | — | Maps and hashers |
| `lasso`, `string-interner` | — | Interning |

## Zero-copy and byte casting

| Crate | Version | Notes |
|---|---|---|
| `zerocopy` | 0.8.x (ignore the 0.9 alpha) | Derives: `FromBytes`, `TryFromBytes`, `FromZeros`, `IntoBytes` (was `AsBytes` in 0.7), `KnownLayout`, `Immutable`, `Unaligned`. Macros `transmute!`, `transmute_ref!`, `try_transmute!` |
| `bytemuck` | 1.25 | `Pod`, `Zeroable`, `NoUninit`, `AnyBitPattern`; `cast_slice`, `from_bytes`, `try_*`, `checked::*`. No advisories |
| `rkyv` | **≥ 0.8.17** | Zero-copy archives. `rkyv::to_bytes::<rancor::Error>(&v)`, `rkyv::access::<ArchivedT, _>(&bytes)`. RUSTSEC-2026-0233/0234/0235: crafted archives caused UAF/OOB reads even through the validating API in earlier versions |
| `yoke` / `zerofrom` | 0.8 / 0.1 | Attach a borrowed view to its owner (`Yoke<Y, C>`) |
| `memmap2` | ≥ 0.9.11 | `unsafe { Mmap::map(&file)? }`. RUSTSEC-2026-0186 in `advise_range`/`flush_range` |
| `serde` + `#[serde(borrow)]` | — | Borrowed deserialization |

## Self-reference and pinning

| Crate | Version | Notes |
|---|---|---|
| `self_cell` | 1.3 (min 1.0.2) | Preferred. `self_cell!{ struct X { owner: O, #[covariant] dependent: D } }` |
| `ouroboros` | 0.18.5 (min 0.16) | More features (multiple fields, async builders); no release since Jan 2025 |
| `yoke` | 0.8 | See above |
| `pin-project-lite` | 0.2.18 | Declarative, tiny; first choice for projections |
| `pin-project` | 1.2 | Attribute macro; enums, `PinnedDrop`, `!Unpin` control |
| `pinned-init` → `pin-init` | 0.0.10 (rename in progress) | In-place pinned initialization (Rust-for-Linux). The `pin-init` 0.2.0 on crates.io from 2021 is a *different* crate |
| `elsa` | — | Append-only `FrozenMap`/`FrozenVec` giving `&V` from `&self` |

## Concurrency

| Crate | Version | Notes |
|---|---|---|
| `parking_lot` | **0.13** (breaking: MSRV 1.95, edition 2024) | `const_mutex`/`const_rwlock` removed (use `Mutex::new` in const), `RecursiveRwLock` split out, no automatic eventual fairness. 0.12 code may need changes |
| `crossbeam` (`-epoch` ≥ 0.9.20, `-channel` ≥ 0.5.15, `-utils`, `-queue`, `-deque`) | 0.8.5 | `epoch::pin()`, `Atomic<T>`, `CachePadded`, `ArrayQueue`/`SegQueue`, MPMC channels |
| `arc-swap` | 1.9 | `ArcSwap::from_pointee`, `load`, `store`, `rcu` |
| `dashmap` | 6.2 (7.0 rc stalled) | Sharded map; guards hold shard locks — re-entrancy deadlocks |
| `papaya` | 0.2 | Lock-free map on `seize` |
| `seize` | 0.5 | Hyaline reclamation: `Collector`, `enter()`, `protect`, `retire` |
| `haphazard` | 0.1.8 | Hazard pointers; no release since 2023 |
| `rayon` | — | Data parallelism |
| `once_cell` | 1.21 | Only for `race::*`, `no_std`, or old MSRV |
| `qcell`, `ghost-cell` | 0.5 / 0.2 (dormant) | Statically-checked cells (zero-cost interior mutability via tokens) |
| `tokio`, `futures`, `async-channel`, `event-listener` | — | Async primitives |

## Cycles and GC

Default advice: `Rc`/`Weak`, `Rc::new_cyclic`, or handles. If a tracing collector is really needed: `gc-arena` 0.7 (`Arena`, `Gc`, `Collect`, `Mutation` — used by language runtimes) or `dumpster` 2.1 (`unsync::Gc`/`sync::Gc`, `#[derive(Trace)]`; small user base). `bacon_rajan_cc` is dormant.

## FFI

| Crate | Version | Notes |
|---|---|---|
| `bindgen` | 0.73 | C/C++ headers → Rust declarations |
| `cbindgen` | 0.29 | Rust → C/C++ headers |
| `cc`, `pkg-config`, `cmake` | — | Building/finding native code in `build.rs` |
| `cxx` | ≥ 1.0.195 (now 1.0.205) | Safe C++ bridge. RUSTSEC-2026-0202 (`let_cxx_string!` exception safety) |
| `libc` | 0.2.x (1.0 is alpha) | Raw libc types/functions |
| `pyo3` | **≥ 0.29** (now 0.30, MSRV 1.85) | `Python::attach`/`detach` (renamed from `with_gil`/`allow_threads` in 0.26), `Bound<'py, T>`. RUSTSEC-2026-0176/0177 fixed in 0.29 |
| `napi` / `napi-derive` | 3.x | Node.js addons |
| `wasm-bindgen` | 0.2.130 | JS ↔ WASM |
| `uniffi` | 0.33 | Kotlin/Swift/Python bindings from one definition |
| `diplomat` | 0.17 | Multi-language FFI generator |
| `safer-ffi` | 0.1.13 | Slow-moving |
| `tauri` | 2.x | See `ffi.md` |

## Embedded

| Crate | Version | Notes |
|---|---|---|
| `embedded-alloc` | 0.7 | `LlffHeap`/`TlsfHeap` (renamed from `Heap` in 0.6), `embedded_alloc::init!` |
| `talc` | 5.1 | v5 API differs from v4 (`TalcLock`, `TalcCell`, `Source`) — old examples do not compile |
| `linked_list_allocator` | ≥ 0.10.2 | `LockedHeap` |
| `static_cell` | ≥ 2.1.1 | `StaticCell::init -> &'static mut T`. RUSTSEC-2025-0045 (missing `Send` bound) |
| `critical-section` | **1.2.0** (1.3.0 was yanked) | `critical_section::with`, `Mutex<RefCell<T>>` |
| `portable-atomic` | 1.15 | Atomics on targets without CAS / 64-bit |
| `embedded-hal` 1.0, `embassy-*`, `rtic` | — | HAL traits, async executor, real-time framework |
| `defmt`, `panic-probe`, `flip-link` | — | Logging, panic handler, stack-overflow protection |

## Verification

`loom` 0.7 · `shuttle` 0.9 · `kani-verifier` 0.68 · `cargo-careful` 0.4 · `cargo-fuzz` 0.13 / `libfuzzer-sys` 0.4 · `arbitrary` 1.5 · `proptest` 1.12 · `cargo-audit` 0.23 · `cargo-deny` 0.22 · `cargo-geiger` 0.14 · `cargo-semver-checks` 0.52 · `trybuild` (compile-fail tests) · `static_assertions`. Commands in `verification.md`.

## Do not use

| Crate | Why | Instead |
|---|---|---|
| `owning_ref` | unsound, no fix (RUSTSEC-2022-0040) | `self_cell`, `yoke` |
| `rental` | abandoned (RUSTSEC-2021-0134) | `self_cell`, `ouroboros` |
| `generational-arena` | archived (RUSTSEC-2024-0014) | `slotmap` |
| `memmap` (v1) | unmaintained (RUSTSEC-2020-0077) | `memmap2` |
| `moveit` | repository archived | redesign, or `cxx` for C++ move semantics |
| `lazy_static` | superseded | `LazyLock` |
| `mem::uninitialized`, `static mut`, `transmute` for lifetimes | UB-prone / deprecated | `MaybeUninit`, interior-mutable statics, redesign |

## Further reading

- The Rustonomicon — https://doc.rust-lang.org/nomicon/
- `std::ptr` module docs (the normative provenance text) — https://doc.rust-lang.org/std/ptr/index.html
- The Rust Reference: behaviour considered undefined — https://doc.rust-lang.org/reference/behavior-considered-undefined.html
- Unsafe Code Guidelines — https://rust-lang.github.io/unsafe-code-guidelines/
- Learn Rust With Entirely Too Many Linked Lists — https://rust-unofficial.github.io/too-many-lists/
- Rust Atomics and Locks (Mara Bos) — https://marabos.nl/atomics/
- The Rust Performance Book — https://nnethercote.github.io/perf-book/
- Ralf Jung on provenance — https://www.ralfj.de/blog/2020/12/14/provenance.html , https://www.ralfj.de/blog/2022/04/11/provenance-exposed.html
- Tree Borrows — https://perso.crans.org/vanille/treebor/
- Rust for Rustaceans (Jon Gjengset) — https://rust-for-rustaceans.com/
