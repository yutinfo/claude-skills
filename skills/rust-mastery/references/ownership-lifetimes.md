# Ownership, borrowing, lifetimes

Contents: [the model](#the-model) · [error table](#error-table) · [moves](#moves-copies-and-partial-moves) · [borrow splitting](#borrow-splitting) · [lifetimes](#lifetimes-are-constraints-not-durations) · [elision](#elision) · [`'static`](#static) · [variance](#variance) · [HRTB](#higher-ranked-bounds) · [closures](#closures) · [checker limits](#sound-code-the-checker-rejects) · [signature design](#signature-design)

Code fences tagged `rust` compile on 1.100 / edition 2024; `rust,ignore` are fragments.

## The model

- A value has one owner. Assignment, passing by value and returning **move** (a `memcpy` plus the source becoming unusable) unless the type is `Copy`.
- `&T` — shared, read-only (except through `UnsafeCell`), `Copy`. `&mut T` — exclusive, not `Copy`, but implicitly **reborrowed** (`&mut *r`) when passed to a function, which is why you can use `r` again afterwards.
- At any point, a place has either any number of live `&` or exactly one live `&mut`. "Live" means *will be used again* (non-lexical lifetimes), not "in scope".
- A reference must not outlive its referent. The borrow checker proves this per function, using only signatures of callees — it never looks inside another function body. This is why signatures matter so much.

## Error table

| Code | Message | Real cause | Fixes, cheapest first |
|---|---|---|---|
| E0382 | use of moved value | Value moved earlier (often into a closure, a `for` loop, or a method taking `self`) | Borrow instead (`&x`, `.iter()`); `clone` if two owners are intended; `as_ref()`/`as_deref()` on `Option`; restructure so the move is last |
| E0499 | cannot borrow as mutable more than once | Two `&mut` to overlapping places are both live | Shorten the first borrow; split borrows by field; `split_at_mut` / `get_disjoint_mut`; index instead of holding references; `mem::take` the part out |
| E0502 | cannot borrow as mutable because also borrowed as immutable | A `&` is still live across a mutation (classic: iterate + push; hold `&v[i]` then `v.push`) | Copy/clone the small value out first; collect indices then mutate; `retain`/`drain`/`extract_if`; entry API for maps |
| E0505 | cannot move out because it is borrowed | Moving a value while a reference into it is live | End the borrow first; move earlier; clone the borrowed part |
| E0506 | cannot assign because it is borrowed | Same as E0502 with assignment | Same |
| E0507 | cannot move out of borrowed content / index | Moving a non-`Copy` field through `&` or out of a `Vec` slot | `clone`; `mem::take`/`replace`; `Option::take`; `swap_remove`; match on `&x`/`ref` |
| E0515 | cannot return reference to local | Returning a borrow of something that dies at function end | Return the owned value; take a buffer `&mut` argument; `Cow`; store it in `self` first |
| E0597 | does not live long enough | Referent dropped while borrow still used | Move the owner to an outer scope; own instead of borrow; check declaration order (later locals drop first) |
| E0716 | temporary value dropped while borrowed | Borrowing from a temporary that dies at the `;` | Bind the temporary with `let` first |
| E0106 | missing lifetime specifier | Elision cannot guess which input the output borrows from | Add `'a` linking output to the right input; or return owned |
| E0373 | closure may outlive the current function | Closure borrows a local but must be `'static` (thread, task) | `move`; `thread::scope`; clone an `Arc` in |
| E0521 / E0759 | borrowed data escapes | A non-`'static` reference flows into something requiring `'static` | Own the data (`String`, `Arc<T>`); scoped threads; don't spawn |
| E0308 "lifetime mismatch" | one type is more general | Variance/HRTB mismatch (often closures or `fn` pointers) | Annotate the closure parameter type; use `for<'a>`; see HRTB below |
| E0596 | cannot borrow as mutable (not declared mutable / behind `&`) | Missing `mut`, or mutating through a shared reference | Add `mut`; take `&mut self`; interior mutability if sharing is intended |

**Diagnosis procedure.** Find the two conflicting uses in the message. Ask which one could be shorter, earlier, or by value. Only then choose a fix. If the same error keeps reappearing after local fixes, the ownership design is wrong — go to `design-alternatives.md`.

## Moves, copies and partial moves

```rust
#[derive(Default)]
struct Job { name: String, payload: Vec<u8>, attempts: u32 }

fn requeue(job: &mut Job) -> Vec<u8> {
    // Cannot move a field out through &mut: the struct must stay whole.
    // Take it, leaving a cheap valid value behind.
    job.attempts += 1;
    std::mem::take(&mut job.payload)
}

fn consume(job: Job) -> (String, Vec<u8>) {
    // With ownership, partial moves are fine: destructure.
    let Job { name, payload, .. } = job;
    (name, payload)
}
```

- `mem::take` (needs `Default`), `mem::replace`, `mem::swap`, `Option::take`, `Option::replace`, `Vec::swap_remove`, `Vec::drain` are the safe ways to move out of a borrowed place.
- A type with a `Drop` impl cannot be partially moved out of or destructured by value; hold fields in `Option`/`ManuallyDrop`, or provide an `into_parts(self)` that uses `ManuallyDrop` + `ptr::read`.
- `Copy` is only for types where a bitwise copy is a complete, independent value. Never implement `Copy` for something that owns a resource.
- Edition 2021+ closures capture **disjoint fields**, not whole variables — `|| self.a.len()` borrows only `self.a`.

## Borrow splitting

The checker tracks struct fields separately but treats a method call `self.f()` as borrowing all of `self`, and indexing `v[i]` as borrowing all of `v`.

```rust
struct World { positions: Vec<f32>, velocities: Vec<f32>, log: Vec<String> }

impl World {
    // Fails if written as self.pos_mut() + self.vel(): each borrows all of self.
    fn step(&mut self, dt: f32) {
        let World { positions, velocities, log } = self; // three independent borrows
        for (p, v) in positions.iter_mut().zip(velocities.iter()) {
            *p += v * dt;
        }
        log.push(format!("stepped {dt}"));
    }
}

fn swap_ends(v: &mut [String]) {
    if let Ok([a, b]) = v.get_disjoint_mut([0, v.len().saturating_sub(1)]) {
        std::mem::swap(a, b);
    } // Err if the indices overlap or are out of bounds — no panic, no unsafe
}
```

Tools: destructuring, free functions taking the fields they need, `split_at_mut`, `split_first_mut`, `chunks_mut`, `iter_mut`, `get_disjoint_mut` (slices and `HashMap`, 1.86), `Cell::as_slice_of_cells`. A "view struct" (`struct Parts<'a> { a: &'a mut A, b: &'a B }`) returned from one method is the scalable form of the same idea.

## Lifetimes are constraints, not durations

`'a` on a reference is a *region of code during which the referent must stay borrowed*. Annotations never change how long anything lives; they only tell the checker how inputs and outputs are related. `fn f<'a>(x: &'a T, y: &'a T) -> &'a T` says "the result may borrow from either, so both must outlive every use of the result".

- Give different inputs different lifetimes unless they truly must be tied — over-unifying is the commonest cause of mysterious "still borrowed" errors:

```rust
struct Parser<'src> { src: &'src str, pos: usize }

impl<'src> Parser<'src> {
    // Returns a slice of the *source*, not of the parser: callers may keep
    // tokens after the parser is mutated or dropped.
    fn next_token(&mut self) -> Option<&'src str> {
        let rest = &self.src[self.pos..];
        let tok = rest.split_whitespace().next()?;
        self.pos += rest.find(tok)? + tok.len();
        Some(tok)
    }
}
```

  Had it returned `&str` (elided to `&'self str`), every token would keep the parser mutably borrowed.
- `&'a mut T<'a>` (same lifetime inside and out) borrows the value for its entire existence — almost always a mistake.
- `T: 'a` means "T contains no references shorter than `'a`". It says nothing about how long a `T` value lives.

## Elision

1. Each elided input lifetime gets its own parameter.
2. If there is exactly one input lifetime, outputs get it.
3. If there is `&self`/`&mut self`, outputs get *its* lifetime (this is what bit `next_token` above).

`impl Trait` in return position: in edition 2024 it captures **all** in-scope lifetimes and type parameters. Use `impl Trait + use<'a, T>` (1.82) to capture fewer, e.g. `-> impl Iterator<Item = u32> + use<>` to promise the result borrows nothing.

`dyn Trait` has a default object lifetime: `Box<dyn Trait>` is `Box<dyn Trait + 'static>`, `&'a dyn Trait` is `&'a (dyn Trait + 'a)`. Write `Box<dyn Trait + 'a>` to box something that borrows.

## `'static`

- `&'static T` — a reference valid for the rest of the program (literals, statics, leaked boxes).
- `T: 'static` — the type holds no non-static borrows. `String`, `Vec<u8>`, `Arc<Mutex<T>>` all satisfy it. It does **not** mean "lives forever" or "immutable".
- `thread::spawn` and `tokio::spawn` need `'static` because the spawned work may outlive the caller's stack frame. Fixes: move owned data in; share with `Arc`; or avoid the bound with `std::thread::scope`.
- `Box::leak(b) -> &'static mut T` is the legitimate way to make a runtime value static (config loaded once). It is a deliberate leak; fine once, a bug in a loop.

## Variance

Variance decides when `F<'long>` may be used as `F<'short>`.

| Type | in `'a` | in `T` |
|---|---|---|
| `&'a T` | covariant | covariant |
| `&'a mut T` | covariant | **invariant** |
| `Box<T>`, `Vec<T>`, `Option<T>`, `NonNull<T>`, `*const T` | — | covariant |
| `*mut T`, `Cell<T>`, `UnsafeCell<T>`, `RefCell<T>`, `Mutex<T>` | — | **invariant** |
| `fn(T) -> U` | — | **contra**variant in `T`, covariant in `U` |
| `PhantomData<X>` | same as `X` | same as `X` |
| `dyn Trait<T> + 'a` | covariant | invariant |

Why `&mut T` is invariant: if `&mut Vec<&'static str>` could become `&mut Vec<&'short str>`, you could push a short-lived string into a vector that someone else believes holds only `'static` ones.

Practical consequences:
- A struct is as restrictive as its most restrictive use of each parameter. One `Cell<&'a T>` field makes the whole struct invariant in `'a` — callers then get "lifetime may not live long enough" when trying to shorten it.
- When writing a raw-pointer type, pick `NonNull<T>`/`*const T` for covariance (owning containers, like `Vec`) or `*mut T` / `PhantomData<&'a mut T>` / `PhantomData<fn(T) -> T>` for invariance (anything handing out `&mut T` to shared state, any cell). Getting covariance when invariance was required is **unsound** (RUSTSEC-2023-0070 `self_cell`, RUSTSEC-2022-0040 `owning_ref`).
- Useful markers: `PhantomData<T>` (owns a `T`), `PhantomData<&'a T>` (borrows), `PhantomData<fn() -> T>` (covariant, no ownership, always `Send + Sync`), `PhantomData<*const ()>` (opt out of `Send`/`Sync`), `PhantomData<fn(&'a ()) -> &'a ()>` (invariant "brand" lifetime).

## Higher-ranked bounds

`for<'a> Fn(&'a str) -> &'a str` means "works for *every* lifetime the caller picks", as opposed to one specific lifetime chosen from outside.

```rust
// The callback is handed a borrow that only exists inside `with_line`,
// so no single outer lifetime could name it.
fn with_line<R>(f: impl for<'a> FnOnce(&'a str) -> R) -> R {
    let line = String::from("temporary");
    f(&line)
}

fn main() {
    let n = with_line(|s| s.len()); // fine: returns usize
    assert_eq!(n, 9);
}
```

- `Fn(&T)` in a bound already desugars to `for<'a> Fn(&'a T)`.
- Closures whose parameter type is not annotated sometimes get inferred with one fixed lifetime and then fail a `for<'a>` bound ("implementation of `FnOnce` is not general enough"). Fix by annotating the parameter (`|s: &str|`) or passing through a helper `fn constrain<F: for<'a> Fn(&'a str) -> &'a str>(f: F) -> F { f }`.
- A closure cannot return a borrow tied to its *own* captured state for each call ("lending closure") — use a method on a struct, or return owned data.

## Closures

| Captures used how | Trait | Capture mode |
|---|---|---|
| Read only | `Fn` | by `&` (fields captured individually) |
| Mutated | `FnMut` | by `&mut` |
| Moved out / consumed | `FnOnce` | by value |

`move` forces by-value capture of every mentioned place; it does not change which `Fn*` trait is implemented. To move some things and borrow others, rebind before the closure: `let cfg = &cfg; let tx = tx.clone(); move || …`. Async closures (`async || {}`, 1.85) implement `AsyncFn*` and can lend captures to the returned future, which plain `|| async {}` cannot.

## Sound code the checker rejects

Know these so you do not misdiagnose them as your bug:

1. **Conditional return of a borrow (NLL problem case #3).**

```rust
use std::collections::HashMap;

fn get_or_insert(map: &mut HashMap<u32, String>, k: u32) -> &String {
    // `if let Some(v) = map.get(&k) { return v; } map.insert(..)` is rejected:
    // the returned borrow is considered live across the insert.
    map.entry(k).or_insert_with(|| k.to_string())
}
```

   Fixes: entry API; look up twice (`contains_key` then index); return an index/key instead of a reference. Polonius (next-gen checker) accepts the original; it is not stable as of 1.100.
2. **Borrowing through a method hides field disjointness** — see borrow splitting.
3. **Two elements of one collection mutably** — `get_disjoint_mut`, `split_at_mut`, `iter_mut`.
4. **Self-referential structs** — a field cannot borrow a sibling field in safe Rust at all; see `design-alternatives.md`.
5. **Lending iterators** — `Iterator::Item` cannot borrow from the iterator itself. Use a `while let Some(x) = it.next()` method with a GAT-based trait, or yield owned/indexed items.

## Signature design

- Parameters: `&str` over `&String`, `&[T]` over `&Vec<T>`, `&T` over `&Box<T>`; `impl AsRef<Path>` / `impl Into<String>` at API edges when callers have mixed types. Take ownership (`String`, `Vec<T>`) when you will store it — never take `&T` and clone inside; let the caller decide.
- Returns: owned by default. Return a borrow only when it borrows from an argument. `Cow<'a, str>` when the result is *usually* the input unchanged. `impl Iterator<Item = &T> + '_` for lazy views.
- Out-parameters (`buf: &mut Vec<u8>`, `&mut String`) let callers reuse allocations across calls — the standard idiom for hot paths (`read_line`, `read_to_end`).
- Getters: `fn name(&self) -> &str`, `fn name_mut(&mut self) -> &mut String`, `fn into_name(self) -> String`. Naming convention: `as_` (free borrow→borrow), `to_` (costly, borrow→owned), `into_` (owned→owned).
- Struct holding a reference (`struct View<'a>`) is right for short-lived views/iterators/parsers; wrong for long-lived state — that should own its data, or the lifetime parameter spreads through the whole program.
- `Deref` only for smart-pointer-like types. Using it for "inheritance" produces confusing method resolution and borrow errors.
