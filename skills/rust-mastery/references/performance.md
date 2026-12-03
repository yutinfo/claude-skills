# Memory-level performance

Contents: [method](#method) · [measuring](#measuring) · [removing allocations](#removing-allocations) · [allocation floor](#find-the-allocation-floor) · [strings](#strings) · [collections](#collections) · [zero-copy](#zero-copy) · [data layout](#data-layout-and-the-cache) · [copies and moves](#copies-moves-and-inlining) · [bounds checks](#bounds-checks-and-iteration) · [build configuration](#build-configuration) · [memory footprint](#reducing-memory-footprint) · [anti-patterns](#anti-patterns)

## Method

1. **Have a number**: a benchmark or a production metric that is too slow or too big. Without it, stop.
2. **Profile** to find where time/memory goes. Intuition about hot spots is wrong often enough that skipping this wastes the effort.
3. **Change one thing**, re-measure, keep it only if it wins. Record the before/after in the commit.
4. Prefer, in order: a better algorithm or data structure → fewer allocations → better layout → micro-optimizations → `unsafe`. Each step down yields less and costs more.

Always measure release builds (`--release`); debug builds are 10–100× slower and distort everything.

## Measuring

| Question | Tool |
|---|---|
| Where is CPU time going? | `perf record -g` + `perf report`, `cargo flamegraph`, `samply` (Firefox profiler UI); set `debug = "line-tables-only"` in `[profile.release]` for symbols |
| How many allocations, from where, how big, how long-lived? | `dhat` crate (heap profile → DHAT viewer), `heaptrack` (Linux), Instruments (macOS) |
| Is this path allocation-free? | counting `GlobalAlloc` in a test (lab `tests/counting_alloc.rs`) |
| Peak RSS? | `/usr/bin/time -v`, `heaptrack`, jemalloc stats (`tikv-jemalloc-ctl`) |
| Micro-benchmarks | `criterion` or `divan`; wrap inputs/outputs in `std::hint::black_box` |
| Instruction/cache behaviour, CI-stable | `iai-callgrind` (Valgrind), `perf stat -e cache-misses,branch-misses` |
| What code did this compile to? | `cargo asm` (cargo-show-asm), godbolt |
| How big is each type? | `size_of` asserts; `-Zprint-type-sizes` (nightly) |
| What bloats the binary? | `cargo bloat`, `cargo llvm-lines` (generic instantiations) |

## Removing allocations

An allocation costs ~20–100 ns plus cache misses later, and takes a lock or thread-cache hit in the allocator. Hot loops should usually perform none.

| Pattern | Replacement |
|---|---|
| `Vec::new()` then many `push` | `Vec::with_capacity(n)`; `collect()` from an `ExactSizeIterator` pre-sizes automatically; `extend` reserves from `size_hint` |
| New `Vec`/`String` per loop iteration | hoist it out; `clear()` each iteration (keeps capacity) |
| Function returns a fresh `Vec`/`String` each call | take `out: &mut Vec<T>` / `&mut String`; or return `impl Iterator` |
| `.collect::<Vec<_>>()` only to iterate again | chain the iterators; `collect` only at the end |
| `x.clone()` to satisfy the borrow checker | borrow; restructure; `mem::take`; `Rc`/`Arc` if truly shared |
| Normalized copy of every key (`to_lowercase()`, `trim().to_string()`) inserted into a map | borrowed key with normalizing `Hash`/`Eq` — see the allocation floor below |
| `to_string()`/`format!` for a map lookup key | look up by `&str` (`HashMap<String, V>::get(&str)` works via `Borrow`); for composite keys use `hashbrown`'s `Equivalent` or a tuple of borrows with the raw-entry-style API |
| `Box<dyn Trait>` per small object | `enum`; generics; arena |
| Short `Vec`s (usually ≤ N elements) | `SmallVec<[T; N]>` / `ArrayVec<T, N>` — measure: bigger inline size and a branch on every access |
| Many small long-lived allocations freed together | bump arena (`bumpalo`) |
| `Vec<Vec<T>>` (jagged) | one flat `Vec<T>` + offsets (`Vec<Range<u32>>`) |
| `Vec<String>` of many small strings | one `String` + spans; interning (`lasso`, `string-interner`); `CompactString` |
| Recursion building intermediate collections | pass an accumulator `&mut Vec` down |
| `iter().map(..).collect::<Vec<_>>()` then `join` | `write!` into one `String`; `itertools::join` |
| `Arc::clone` per call on a hot path | pass `&Arc<T>`/`&T` |
| Sorting with allocated keys | `sort_by_cached_key`, or `sort_unstable_by_key` with cheap keys |
| `HashMap` created per call | reuse and `clear()`; or a sorted `Vec` + binary search for small sets |

Other levers: a faster global allocator (`mimalloc`, `jemalloc`, `snmalloc`) is a one-line change worth 0–30 % on allocation-heavy multi-threaded workloads; `Vec::shrink_to_fit` only for long-lived buffers that over-grew; `Box<[T]>` for frozen data.

`Cow<'_, str>` makes "usually unchanged" paths allocation-free:

```rust
use std::borrow::Cow;

fn normalize(input: &str) -> Cow<'_, str> {
    if input.bytes().any(|b| b.is_ascii_uppercase()) {
        Cow::Owned(input.to_ascii_lowercase()) // allocate only when needed
    } else {
        Cow::Borrowed(input)
    }
}

fn main() {
    assert!(matches!(normalize("already lower"), Cow::Borrowed(_)));
    assert_eq!(normalize("Mixed"), "mixed");
}
```

### Find the allocation floor

Before optimizing, work out the *minimum* this function could possibly allocate: what must the **result** own, plus the working structures whose size cannot be known up front. Everything else is avoidable. If the result is "the top 5 words", the floor is about five `String`s and one table — not one `String` per distinct word, and certainly not one per occurrence. Comparing your measured count with the floor tells you whether you are done; stopping at "much better than before" leaves the largest win on the table.

The usual gap between a first rewrite and the floor is **owned intermediate keys**: normalizing (lowercasing, trimming, parsing) into a fresh `String` so it can go into a map. Remove it by letting the map hold *borrowed* slices of the input and moving the normalization into `Hash`/`Eq`, so equal-after-normalization slices land in the same bucket without ever being rewritten. Materialize owned values only for what is returned.

```rust
use std::collections::HashMap;
use std::hash::{Hash, Hasher};

/// A borrowed key that compares and hashes ASCII-case-insensitively.
/// `Hash` and `Eq` must agree: both look at the lowercased bytes.
#[derive(Clone, Copy)]
struct Folded<'a>(&'a [u8]);

impl PartialEq for Folded<'_> {
    fn eq(&self, other: &Self) -> bool { self.0.eq_ignore_ascii_case(other.0) }
}
impl Eq for Folded<'_> {}
impl Hash for Folded<'_> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        for b in self.0 { state.write_u8(b.to_ascii_lowercase()); }
        state.write_u8(0xff); // terminator, as `str`'s Hash does
    }
}

fn count<'a>(words: impl Iterator<Item = &'a str>) -> HashMap<Folded<'a>, usize> {
    let mut counts = HashMap::new();
    for w in words {
        *counts.entry(Folded(w.as_bytes())).or_insert(0) += 1; // no allocation per word
    }
    counts
}

fn main() {
    let counts = count("Error ERROR warn error".split(' '));
    assert_eq!(counts[&Folded(b"error")], 3);
    assert_eq!(counts.len(), 2);
}
```

The same move generalizes: key by `&str`/`&[u8]`/an index or `Range` into the input, by an interned id, or by a `Copy` struct of borrowed parts; sort and select on borrowed data (`select_nth_unstable_by` then sort only the top `n`); convert to owned types in the final `map(..).collect()`. The cost is a lifetime tying the working set to the input, which is exactly right for a function that takes `&str` and returns owned results.

## Strings

- `String` is UTF-8 bytes; indexing by char is O(n) (`char_indices`), slicing by byte offset is O(1) and panics off a char boundary.
- `format!` allocates; `write!(buf, …)` appends into an existing `String` (`use std::fmt::Write`). `itoa`/`ryu` for number formatting hot paths.
- `to_string()` on `&str` and `String::from` are the same cost; `to_owned()` is clearest.
- Concatenation: `a + &b` reuses `a`'s buffer; `[a, b, c].concat()` / `join` pre-size.
- Immutable shared text: `Arc<str>` (16-byte handle, one allocation, O(1) clone) or `Box<str>` (16 bytes, no spare capacity).
- Small-string types (store short strings inline, no allocation): `compact_str::CompactString` (24 bytes, up to 24 inline, mutable), `smol_str::SmolStr` (immutable, O(1) clone), `ecow::EcoString`.
- `bytes::Bytes` for refcounted byte slices (network buffers): `slice()`/`split_to` are O(1) and share the allocation.
- Compare/hash/search on bytes when ASCII suffices (`eq_ignore_ascii_case`, `memchr` crate).

## Collections

- **`HashMap`** default hasher is SipHash-1-3: DoS-resistant, slow for small keys. For trusted keys switch hasher: `rustc_hash::FxHashMap` (integers, pointers), `ahash::AHashMap`, `foldhash`. Keep the default for attacker-controlled keys.
- `entry()` does one lookup for check-then-insert. `HashMap::get_disjoint_mut` for several values at once.
- Small maps (≲ 16 entries): linear search in a `Vec<(K, V)>` often wins.
- **`BTreeMap`** when order/range queries matter; **`indexmap`** for insertion order + index access; **sorted `Vec` + `binary_search`/`partition_point`** for build-once-query-many (best cache behaviour).
- **`VecDeque`** for queues; `Vec::remove(0)` is O(n). `swap_remove` is O(1) when order does not matter.
- `Vec::retain`, `dedup`, `drain`, `extract_if`, `splice` do bulk edits in one pass instead of repeated O(n) removals.
- `sort_unstable` is faster and allocation-free vs. `sort` (stable, allocates scratch); `select_nth_unstable` for top-k/median.
- Bit sets (`fixedbitset`, `bitvec`) instead of `Vec<bool>`/`HashSet<usize>` for dense small-integer sets.
- `LinkedList`: almost never — pointer chasing defeats the cache; a `VecDeque` or `Vec` with indices is faster for nearly every workload.

## Zero-copy

- **Parsing**: return `&str`/`&[u8]` slices of the input instead of owned copies (the parser struct carries `'src`). `serde` with `#[serde(borrow)]` on `&'de str`/`Cow<'de, str>` fields.
- **Binary formats**: view bytes as typed structs with `zerocopy` 0.8 (`#[derive(FromBytes, IntoBytes, KnownLayout, Immutable)]`, `T::ref_from_bytes`) or `bytemuck` (`Pod`, `from_bytes`, `cast_slice`) — they verify size/alignment/no-padding at compile time or runtime. `rkyv` (≥ 0.8.17 — earlier versions have validation advisories) for zero-copy deserialization of whole object graphs; always use the validating `access` on untrusted input.
- **Files**: `memmap2::Mmap` maps a file into memory; it is `unsafe` because another process truncating/modifying the file causes SIGBUS or changes bytes under a `&[u8]`. Fine for files you control.
- **I/O**: `BufReader`/`BufWriter` (unbuffered small reads/writes are syscalls); `read_to_end` into a reused `Vec`; vectored I/O (`IoSlice`) to avoid concatenating; `io::copy` uses `sendfile`/`splice` where possible.
- **Sharing instead of copying**: `Arc<[T]>`, `Bytes`, slices of one big buffer.

## Data layout and the cache

A cache miss to RAM costs ~100 ns — hundreds of instructions. Layout often matters more than instruction count.

- **Contiguous beats linked**: `Vec<T>` over `Vec<Box<T>>`, `LinkedList`, or tree-of-boxes. Store children in a `Vec`, nodes in an arena, indices instead of pointers.
- **Shrink hot structs** so more fit per cache line: `u32` indices over `usize`/pointers, drop redundant fields, box rarely-used large fields (hot/cold splitting), reorder (`repr(Rust)` already minimizes padding; `repr(C)` does not).
- **Struct of arrays** when a loop touches one or two fields of many objects: `xs: Vec<f32>, ys: Vec<f32>` instead of `Vec<Point>` — denser and SIMD-friendly.
- **Enum size**: every value is as big as the largest variant — box the outliers.
- **False sharing** in threaded code: pad independently-written atomics (`CachePadded`).
- **Access order**: iterate in memory order; process in batches; sort work by key to turn random access into sequential.
- **Alignment for SIMD**: `#[repr(align(32))]` wrappers, `slice::as_simd` (nightly) / `chunks_exact` + `std::arch` intrinsics behind `is_x86_feature_detected!`; let autovectorization work first (see bounds checks).

## Copies, moves and inlining

- A move is a `memcpy` of the value's inline size. Moving a 4 KiB struct through several function returns costs; return large values via `Box`, build them in place in the destination, or pass `&mut` out-parameters. LLVM elides many but not all such copies.
- Pass `Copy` types up to ~2 words by value, larger by reference.
- `#[inline]` is needed for small functions to be inlined *across crates* without LTO (generic functions are already available for inlining). `#[inline(always)]` rarely helps and can hurt; `#[inline(never)]`/`#[cold]` on error paths keeps hot code compact. `hint::cold_path()` (1.95) and `hint::select_unpredictable` (1.88) for branch layout.
- Generics monomorphize: fast code, more of it. For big generic functions called with many types, move the body into a non-generic inner function taking `&[u8]`/`&dyn Trait` to cut compile time and code size.
- `dyn Trait` call = indirect call, no inlining; fine at coarse granularity, costly per-element in inner loops.

## Bounds checks and iteration

- Iterators (`for x in &v`, `iter().zip()`, `chunks_exact`, `windows`, `array_windows` (1.94), `as_chunks` (1.88)) have no bounds checks and vectorize well. Indexing `v[i]` in a loop is checked unless the optimizer can prove the range.
- Help the optimizer: slice once up front (`let v = &v[..n];`), assert lengths equal before a multi-slice loop (`assert_eq!(a.len(), b.len())`), use `chunks_exact` rather than `chunks`, iterate with `zip`.
- `get_unchecked` is a last resort: prove the bound, benchmark that it matters (it frequently does not), and keep a `debug_assert!`.
- Integer overflow checks are off in release by default; `checked_*`/`wrapping_*`/`saturating_*`/`strict_*` (1.91) say what you mean explicitly.
- Floating-point reductions do not autovectorize (non-associative) — accumulate in several independent lanes manually or use explicit SIMD.

## Build configuration

```toml
[profile.release]
opt-level = 3          # "s"/"z" to optimize for size
lto = "fat"            # or "thin": cross-crate inlining, 5–20 % typical
codegen-units = 1      # better optimization, slower builds
panic = "abort"        # smaller, slightly faster; no unwinding/catch_unwind
debug = "line-tables-only"   # keep symbols for profilers
strip = "debuginfo"

[profile.dev.package."*"]
opt-level = 2          # optimize dependencies in dev builds
```

`RUSTFLAGS="-C target-cpu=native"` enables AVX2/etc. for binaries that run only on the build machine class (use runtime detection for distributed binaries). Profile-guided optimization (`cargo pgo`) and BOLT give a further 5–15 % on large branchy programs.

## Reducing memory footprint

1. Measure with a heap profiler: which types, how many, how big.
2. Shrink the dominant type (see `allocation-layout.md` — type sizes) and the dominant container (`shrink_to_fit`, `Box<[T]>`, flat storage).
3. Deduplicate: interning, `Arc` sharing, enums instead of strings.
4. Stream instead of loading: iterators/readers over whole-file buffers; bounded channels; process in chunks.
5. Bound every cache and queue (LRU with a cap; `moka`, `lru`).
6. Check fragmentation and allocator retention if RSS ≫ live heap: try `jemalloc`/`mimalloc`, `malloc_trim`, arena reset.
7. Leaks: growing `Rc`/`Arc` cycles, forgotten tasks, unbounded maps keyed by request ids — find with `heaptrack`/`dhat` "bytes alive at exit" and Miri/LSan in tests.

## Anti-patterns

- Optimizing without a profile; benchmarking debug builds; benchmarks the optimizer deleted (missing `black_box`).
- `unsafe` for speed with no before/after measurement — typically removes a bounds check that cost nothing.
- `clone()` sprinkled to appease the borrow checker in hot code; `collect()` between every iterator stage.
- `Rc<RefCell<T>>`/`Arc<Mutex<T>>` on per-element data in inner loops.
- Premature `SmallVec`/arena/custom allocator before allocation shows up in the profile.
- Holding a lock while doing I/O or allocation-heavy work.
- `String` keys cloned per lookup; `format!` in hot paths; logging that formats eagerly.
- Enormous `async` futures from on-stack arrays (see `pin-async.md`).
