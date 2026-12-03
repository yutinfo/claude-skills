# Verifying memory correctness

Checked against the Miri README and the unstable book on 2026-12-02. All sanitizer and Miri commands need a **nightly** toolchain; they do not change the project's default toolchain.

Contents: [what each tool proves](#what-each-tool-proves) · [the routine](#the-routine) · [Miri](#miri) · [sanitizers](#sanitizers) · [concurrency checkers](#concurrency-checkers) · [fuzzing and property tests](#fuzzing-and-property-tests) · [formal tools](#formal-tools) · [lints and audits](#lints-and-audits) · [tests to write for unsafe code](#tests-to-write-for-unsafe-code) · [reporting](#reporting-what-was-verified)

## What each tool proves

| Tool | Finds | Cannot find | Cost |
|---|---|---|---|
| `rustc` + clippy | type/borrow errors, many lints on suspicious unsafe | anything inside `unsafe` logic | none |
| **Miri** | UB in the executions it runs: out-of-bounds, use-after-free, uninitialized reads, invalid values, misalignment, aliasing violations (SB/TB), data races, leaks, some provenance misuse | UB on paths not executed; most FFI; real hardware/OS behaviour; layout reliance; all interleavings | 10–100× slower; nightly |
| **ASan** | heap/stack out-of-bounds, use-after-free, double free — including in C/C++ linked in | uninitialized reads, aliasing, invalid values | ~2× slower |
| **MSan** | reads of uninitialized memory | everything else; needs all code instrumented | ~3× |
| **TSan** | data races in real executions, including FFI | races not exercised; does not understand `atomic::fence` | 5–15× |
| **LSan** | leaks at exit | — | cheap |
| **loom** | every interleaving *and weak-memory outcome* of a small model | bugs outside the model; needs `loom` types | exponential; tiny tests only |
| **shuttle** | randomized interleavings of larger tests | exhaustive coverage; weak memory | cheap |
| **cargo-fuzz / proptest** | inputs that crash, panic, or trip a sanitizer / assertion | absence of bugs | CPU time |
| **Kani** | proves properties for *all* inputs within bounds (model checking) | unbounded loops/structures; concurrency | setup + solver time |
| **cargo-careful** | UB caught by std's own debug assertions, with FFI working | most UB | ~1× |

No tool proves `unsafe` code sound. They raise confidence in proportion to what the tests exercise — so the test design below matters as much as the tool.

## The routine

`scripts/verify.sh <crate-dir>` automates this:

1. `cargo check --all-targets` and `cargo clippy --all-targets` (deny warnings in CI).
2. `cargo test` (plus `--release` when behaviour could differ: overflow, debug asserts).
3. If the crate has `unsafe` or concurrency: `cargo +nightly miri test`, then again with `MIRIFLAGS="-Zmiri-tree-borrows"`.
4. If it links C/C++ or does heavy pointer work in paths Miri cannot run: ASan (and TSan for threads).
5. If it parses untrusted bytes: a fuzz target.
6. If it has hand-written atomics/lock-free code: a loom model.

## Miri

Install once: `rustup toolchain install nightly --component miri rust-src`.

```bash
cargo +nightly miri test                                   # Stacked Borrows (default)
MIRIFLAGS="-Zmiri-tree-borrows" cargo +nightly miri test   # Tree Borrows
MIRIFLAGS="-Zmiri-strict-provenance" cargo +nightly miri test
MIRIFLAGS="-Zmiri-many-seeds=0..32" cargo +nightly miri test   # vary scheduling/addresses
cargo +nightly miri run                                    # a binary
cargo +nightly miri test -- some_test_name                 # filter
```

| Flag | Effect |
|---|---|
| `-Zmiri-tree-borrows` | use Tree Borrows instead of Stacked Borrows (both experimental; pass **both** to be safe) |
| `-Zmiri-strict-provenance` | error on integer→pointer casts |
| `-Zmiri-permissive-provenance` | silence int→ptr warnings (when exposed provenance is intended) |
| `-Zmiri-symbolic-alignment-check` | catch code that only works because an address happens to be aligned; can false-positive on manual alignment math |
| `-Zmiri-many-seeds[=a..b]` | run each test under many seeds (default 0..64) — different thread schedules and allocation addresses |
| `-Zmiri-seed=N` | reproduce one seed |
| `-Zmiri-disable-isolation` | allow real file system / clock / env (`-Zmiri-isolation-error=warn` is the softer form) |
| `-Zmiri-ignore-leaks` | disable the leak check (on by default) |
| `-Zmiri-backtrace=full` | full backtraces in diagnostics |
| `-Zrandomize-layout` (rustc flag via `RUSTFLAGS`) | shuffle `repr(Rust)` layouts to expose layout assumptions |

Practicalities:
- Shrink workloads under Miri: `let n = if cfg!(miri) { 100 } else { 100_000 };`. Skip untestable tests with `#[cfg_attr(miri, ignore)]`.
- Miri supports threads, atomics, `catch_unwind`, most of std on Linux/macOS/Windows targets; not arbitrary FFI, networking, or inline asm. Run a different target for portability bugs: `cargo +nightly miri test --target s390x-unknown-linux-gnu` (big-endian) or `i686-unknown-linux-gnu` (32-bit).
- Read the report bottom-up: it names the UB, the offending access, and — for borrow violations — where the tag was created and where it was invalidated. "Tag does not exist in the borrow stack" / "is Disabled" = you used a pointer after a conflicting reference was created or written through; re-derive the pointer (see `unsafe-ub.md` → aliasing).
- A leak report ("memory leaked … allocated here") points at the allocation site; look for a path — often an unwinding one — where the owner is forgotten. (This is how the missing free-guard in lab `my_vec.rs` was found.)
- Failing only under one model is still a finding: SB-only failures are often "new `&mut` created while a sibling raw pointer is still in use"; restructure so both pass.

## Sanitizers

```bash
T=x86_64-unknown-linux-gnu    # always pass --target so build scripts/proc-macros are not instrumented
RUSTFLAGS=-Zsanitizer=address cargo +nightly test -Zbuild-std --target $T
RUSTFLAGS=-Zsanitizer=thread  cargo +nightly test -Zbuild-std --target $T
RUSTFLAGS="-Zsanitizer=memory -Zsanitizer-memory-track-origins" cargo +nightly test -Zbuild-std --target $T
RUSTFLAGS=-Zsanitizer=leak    cargo +nightly test --target $T
```

- `-Zbuild-std` (needs the `rust-src` component) rebuilds std instrumented; effectively required for MSan and TSan to avoid false positives, optional but better for ASan.
- Set `RUSTDOCFLAGS` the same way to cover doctests.
- ASan sees C/C++ dependencies too if they are compiled with `-fsanitize=address` (`CFLAGS`/`CXXFLAGS` for `cc`-built code). This is the main tool for FFI code.
- `cargo +nightly careful test` (`cargo install cargo-careful`) builds std with debug assertions — catches e.g. `get_unchecked` out of bounds and invalid `from_raw_parts` — and still runs FFI. `-Zcareful-sanitizer=address` adds ASan.
- Valgrind (`valgrind --leak-check=full target/debug/app`) works on stable binaries without rebuilding; slow but zero setup.

## Concurrency checkers

**loom** — exhaustive model checking of small scenarios.

```toml
[target.'cfg(loom)'.dependencies]
loom = "0.7"
```

```rust,ignore
#[cfg(loom)] use loom::sync::{Arc, atomic::{AtomicUsize, Ordering}};
#[cfg(not(loom))] use std::sync::{Arc, atomic::{AtomicUsize, Ordering}};

#[cfg(loom)]
#[test]
fn increments_are_not_lost() {
    loom::model(|| {
        let n = Arc::new(AtomicUsize::new(0));
        let t: Vec<_> = (0..2).map(|_| {
            let n = n.clone();
            loom::thread::spawn(move || { n.fetch_add(1, Ordering::Relaxed); })
        }).collect();
        for h in t { h.join().unwrap(); }
        assert_eq!(n.load(Ordering::Relaxed), 2);
    });
}
```

`RUSTFLAGS="--cfg loom" cargo test --release`. Keep models to 2–3 threads and a handful of operations; use `loom::cell::UnsafeCell` (`with`/`with_mut`) so it can detect races on plain data. Loom explores orderings permitted by `Relaxed`/`Acquire`/`Release`, so it catches bugs x86 hardware never shows.

**shuttle** (`shuttle::check_random(|| { … }, 1000)` with `shuttle::sync`/`shuttle::thread`) — randomized schedules, scales to bigger tests, no weak-memory exploration.

**Miri** with `-Zmiri-many-seeds` — a cheap first pass over existing `std::thread` tests; detects data races and emulates some weak-memory effects.

**TSan** — for real workloads and FFI.

## Fuzzing and property tests

```bash
cargo install cargo-fuzz
cargo fuzz init && cargo fuzz add parse
cargo +nightly fuzz run parse            # ASan-instrumented libFuzzer; Ctrl-C to stop
```

```rust,ignore
#![no_main]
use libfuzzer_sys::fuzz_target;
fuzz_target!(|data: &[u8]| {
    if let Ok(doc) = mycrate::parse(data) {
        // Round-trip and invariants turn "no crash" into real checks.
        assert_eq!(mycrate::parse(&doc.to_bytes()).unwrap(), doc);
    }
});
```

- Derive `arbitrary::Arbitrary` to fuzz structured inputs or sequences of API operations (`Vec<Op>` applied to your container and to a std model, comparing results — the most effective test for a custom collection).
- `proptest`/`quickcheck` for the same idea inside `cargo test`, with shrinking; these run under Miri (reduce case counts with `cfg!(miri)`).
- Keep the corpus and crashing inputs as regression tests.

## Formal tools

- **Kani** (`cargo install --locked kani-verifier && cargo kani setup`): `#[kani::proof] fn check() { let x: u32 = kani::any(); kani::assume(x < 100); assert!(f(x) < 200); }` — bounded model checking; verifies absence of panics/overflow/UB for all inputs within unwinding bounds. Used to verify parts of std.
- **Creusot**, **Verus**, **Prusti**: deductive verification with specifications; real but specialist tools.
- `static_assertions` / `const { assert!(…) }` for layout and size facts at compile time — free and underused.

## Lints and audits

In `Cargo.toml`:

```toml
[lints.rust]
unsafe_op_in_unsafe_fn = "deny"        # warn-by-default in edition 2024
unsafe_code = "forbid"                 # for crates that should have none

[lints.clippy]
undocumented_unsafe_blocks = "deny"
missing_safety_doc = "deny"
multiple_unsafe_ops_per_block = "warn"
ptr_as_ptr = "warn"                    # prefer .cast()
borrow_as_ptr = "warn"                 # prefer &raw
cast_ptr_alignment = "warn"
mem_forget = "warn"
large_futures = "warn"
```

Useful rustc lints that are on by default in recent versions: `dangling_pointers_from_temporaries` (1.84), `dangling_pointers_from_locals` (1.91), `dangerous_implicit_autorefs` (deny since 1.89), `invalid_null_arguments`, `deref_nullptr` (deny 1.93), `static_mut_refs`, `integer_to_ptr_transmutes`, `invalid_reference_casting` (`&T` → `&mut T`), `unpredictable_function_pointer_comparisons`. Opt-in: `raw_borrows_via_references` (1.99).

Supply chain: `cargo audit` (RustSec advisories), `cargo deny check` (advisories + licences + bans), `cargo geiger` (unsafe usage per dependency), `cargo vet`/`cargo crev` (review tracking), `cargo semver-checks` (accidental API breaks, including auto-trait changes like losing `Send`).

`scripts/unsafe_audit.py <dir>` lists every `unsafe` block, `unsafe fn`, `unsafe impl` and flags the ones lacking a `SAFETY:` comment or `# Safety` doc — use it to scope a review.

## Tests to write for unsafe code

A container or abstraction with `unsafe` inside should have, all run under Miri:

- **Type zoo**: `T = ()` (ZST), `T = u8`, `T = String`/`Box<_>` (has drop, heap pointer), an over-aligned type (`#[repr(align(64))]`), a type with a niche, a `!Unpin` type if relevant.
- **Sizes**: empty, one, exactly-at-capacity, growth across reallocation, shrink to empty.
- **Drop accounting**: an element type that counts live instances (`Rc` strong count or a `Cell` counter) — assert no leaks and no double drops after every operation and on container drop.
- **Panic injection**: an element whose `Clone`/`Drop`/comparison panics on the *n*-th call, inside `catch_unwind`; afterwards the container must drop cleanly and the counter must balance.
- **Lying traits**: iterators with wrong `size_hint`, inconsistent `Ord`/`Hash` — must not cause UB.
- **Borrow shapes**: hold several returned references simultaneously (two-ended iteration, `iter_mut` collected into a `Vec`) so the aliasing checker sees them overlap in time.
- **Differential/model tests**: random operation sequences compared against `Vec`/`VecDeque`/`BTreeMap`.
- **Threads** for `Send`/`Sync` types: concurrent clone/drop/read, with `-Zmiri-many-seeds`, plus a loom model of the core protocol.
- **Compile-fail** tests for the API's *negative* guarantees (a reference must not outlive the arena; a `!Send` type must not cross threads): `/// ```compile_fail` doctests or `trybuild`. A soundness hole often shows up as a test that unexpectedly compiles.

The lab's tests are examples of each.

## Reporting what was verified

Say exactly what ran: "passes `cargo test` and Miri under Stacked Borrows and Tree Borrows (32 seeds); the FFI path is not covered by Miri and was run under ASan" — or "compiled but not run under Miri (no nightly toolchain available)". Never describe `unsafe` code as "safe" or "verified" on the strength of compiling.
