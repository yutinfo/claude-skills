# What changed: Rust 1.80 → 1.100, Edition 2024

Compiled from the official release notes (RELEASES.md through 1.100.1, 2026-11-27) and the compiler's feature-gate tables on 2026-12-02. If the project's `rustc --version` is newer than 1.100, check https://doc.rust-lang.org/releases.html for later changes; if its MSRV (`rust-version` in `Cargo.toml`) is older than a feature below, do not use that feature.

Contents: [headline changes](#headline-changes) · [Edition 2024](#edition-2024-stable-in-185) · [by version](#by-version) · [by topic](#by-topic) · [still unstable](#still-unstable-in-1100) · [behaviour changes that can break or shift code](#behaviour-changes-to-watch)

## Headline changes

| Change | Since | Why it matters |
|---|---|---|
| `Allocator` trait stable; `Box::new_in`, `Vec::new_in`, … | 1.100 | Per-container allocators without nightly. Only `Box` and `Vec` have stable `_in` constructors |
| Never type `!` stable; `Infallible` = `!` | 1.100 | `Result<T, !>`; never-type fallback is `!` on all editions (can change inference in old code) |
| `&raw const` / `&raw mut` | 1.82 | Create raw pointers without an intermediate reference; replaces `addr_of!` |
| Strict provenance APIs | 1.84 | `addr`, `with_addr`, `map_addr`, `ptr::without_provenance`, `ptr::dangling`, `expose_provenance`, `with_exposed_provenance` |
| `unsafe extern` blocks, `#[unsafe(no_mangle)]` | 1.82 (mandatory in ed. 2024) | Old spellings are errors in edition 2024 |
| Panic in `extern "C"` aborts; `"C-unwind"` stable | 1.81 | No more UB from unwinding into C |
| `get_disjoint_mut` | 1.86 | Safe multiple `&mut` into a slice/`HashMap` |
| Let chains (`if let A = x && cond && let B = y`) | 1.88, edition 2024 only | |
| Async closures, `AsyncFn*` | 1.85 | Closures whose futures borrow captures |
| Trait object upcasting | 1.86 | `&dyn Sub` → `&dyn Super` |
| `Vec::into_raw_parts`, `String::into_raw_parts` | 1.93 | No more `ManuallyDrop` dance for FFI |
| `LazyLock`, `LazyCell` | 1.80 | Replace `lazy_static`/`once_cell` |

## Edition 2024 (stable in 1.85)

`edition = "2024"` in `Cargo.toml`; migrate with `cargo fix --edition`.

- **`unsafe_op_in_unsafe_fn` warns**: an `unsafe fn` body needs explicit `unsafe { }` blocks around unsafe operations.
- **`unsafe extern "C" { … }`** required; items inside may be declared `safe fn` / `unsafe fn`.
- **`#[unsafe(no_mangle)]`, `#[unsafe(export_name)]`, `#[unsafe(link_section)]`** required.
- **`static_mut_refs` denied**: no `&STATIC_MUT` / `&mut STATIC_MUT`; use `&raw const/mut`, or better an atomic / `Mutex` / `OnceLock` static.
- **`std::env::set_var` / `remove_var` are `unsafe`** (data race with C `getenv`).
- **RPIT captures all in-scope lifetimes**: `fn f(x: &T) -> impl Iterator<Item = u8>` now borrows `x`. Opt out with `+ use<>` / `+ use<'a, T>`.
- **Temporaries**: `if let` scrutinee temporaries are dropped before the `else` branch; temporaries in a block's tail expression are dropped before the block's locals. Locks/`RefCell` borrows in those positions are released earlier than in 2021.
- **Never-type fallback** is `!` (all editions since 1.100).
- **`gen` is a reserved keyword** (`r#gen` for existing identifiers); `expr_2021` macro fragment specifier; `Box<[T]>::into_iter()` yields elements by value.
- **Cargo**: resolver 3 (MSRV-aware dependency resolution).

## By version

**1.80** `LazyCell`/`LazyLock`; `Option::take_if`; `NonNull` gains the full pointer method set (`add`, `read`, `write`, `copy_to`, …); `IntoIterator for Box<[T]>`; exclusive range patterns.

**1.81** `core::error::Error`; `extern "C"` panic aborts + `C-unwind` ABIs; `hint::assert_unchecked`; `#[expect(lint)]`; `Rc/Arc::make_mut` for unsized types.

**1.82** `&raw`; `unsafe extern`; unsafe attributes; `+ use<..>` precise capturing; `Box/Rc/Arc::new_uninit(_slice)` + `assume_init`; `offset_of!` nested fields; `addr_of!` on statics is safe; `asm!` const operands; const float arithmetic.

**1.83** `&mut`, `*mut` and `&Cell` in const contexts; references to statics in consts; many pointer functions const (`ptr::write`, `NonNull::*`).

**1.84** Strict provenance APIs; `&raw` of a `*ptr` place is safe; lint `dangling_pointers_from_temporaries`; destructors run when a panic unwinds to an `extern "C"` boundary before the abort.

**1.85** Edition 2024; async closures; `ptr::fn_addr_eq`; const `mem::swap`, `ptr::swap`, `Layout::*`, `MaybeUninit::write`.

**1.86** `get_disjoint_mut` (slice, `HashMap`); trait upcasting; `Vec::pop_if`; `OnceLock::wait`; safe `#[target_feature]` functions; debug assertion that dereferenced raw pointers are non-null.

**1.87** `Vec::extract_if`; `Box<MaybeUninit<T>>::write`; `offset_from_unsigned`; `use<..>` in trait-method RPIT; `asm_goto`.

**1.88** Let chains (2024); naked functions `#[unsafe(naked)]`; `Cell::update`; `<[T]>::as_chunks(_mut)`; `hint::select_unpredictable`; `HashMap::extract_if`; lints `dangerous_implicit_autorefs`, `invalid_null_arguments`.

**1.89** `NonNull::from_ref/from_mut`, `NonNull::without_provenance/with_exposed_provenance/expose_provenance`; `_` for inferred const generic arguments; temporary lifetime extension through tuple-struct constructors; `dangerous_implicit_autorefs` deny-by-default.

**1.91** `strict_*` integer operations; `AtomicPtr::fetch_ptr_add/fetch_byte_add/fetch_or/…`; lints `dangling_pointers_from_locals`, `integer_to_ptr_transmutes`; pattern bindings drop in written order; `BTreeMap::extract_if`; `with_exposed_provenance` const.

**1.92** `Box/Rc/Arc::new_zeroed(_slice)`; `&raw` on union fields safe; `RwLockWriteGuard::downgrade`; `MaybeUninit` representation/validity documented; unwind tables emitted even with `panic=abort` on Linux.

**1.93** `Vec::into_raw_parts`, `String::into_raw_parts`; `[MaybeUninit<T>]::{assume_init_drop, assume_init_ref, assume_init_mut, write_copy_of_slice, write_clone_of_slice}`; `unchecked_neg/shl/shr`; `<[T]>::as_array`; global allocators may use TLS and `thread::current()`; `deref_nullptr` deny-by-default; lints `const_item_interior_mutations`, `function_casts_as_integer`.

**1.94** `LazyCell/LazyLock::{get, get_mut, force_mut}`; `<[T]>::array_windows`, `element_offset`; closure capture around patterns changed (can alter drop timing).

**1.95** `if let` guards in `match`; `cfg_select!`; `<*const T>::as_ref_unchecked`, `<*mut T>::as_mut_unchecked`; `Vec::push_mut`/`insert_mut` (return `&mut T`; also `VecDeque`, `LinkedList`); `Layout::{dangling_ptr, repeat, repeat_packed, extend_packed}`; `hint::cold_path`; `Atomic*::update`/`try_update`; `MaybeUninit<[T; N]>` ↔ `[MaybeUninit<T>; N]`.

**1.96** `assert_matches!`; "valid for reads/writes" formally excludes null; `uninhabited_static` deny-by-default; unsize-coercion into `Pin<non-Deref>` forbidden.

**1.97** v0 symbol mangling by default; `pin!` no longer deref-coerces its argument (soundness fix).

**1.98** `Box::as_ptr`/`as_mut_ptr`; `Atomic*::from_mut`, `get_mut_slice`, `from_mut_slice`; stricter `repr(transparent)` "trivial field" rule; lint `invalid_runtime_symbol_definitions`.

**1.99** `Box::into_non_null`/`from_non_null`; `Vec::into_parts`/`from_parts` (`NonNull`-based); `mem::size_of_val_raw`, `align_of_val_raw`, `Layout::for_value_raw`; `IntoIterator for Box<[T; N]>`; `LocalKey<Cell<T>>::update`; C-variadic function definitions + `core::ffi::VaList`; guarantee that `UnsafeCell` contents can be accessed without `get`; `transmute_copy` accepts `?Sized`; `Pin::new_unchecked` safety docs adjusted; allow-by-default lint `raw_borrows_via_references`.

**1.100** `Allocator` trait and `Box`/`Vec` allocator constructors; never type; `mem::DropGuard`; `mem::conjure_zst`; `UnsafeCell::{replace, as_ref_unchecked, as_mut_unchecked}`; `Box::take`, `Box::map`, `Rc::map`, `Arc::map`; `Vec::from_fn`; `extern "custom"` ABI; `box` patterns removed from the parser; `aligned_fields_in_packed` deny lint; `dropping_references`-family lints extended to `drop_in_place`.

## By topic

**Raw pointers** — create with `&raw const/mut place`; cast with `.cast::<U>()`/`.cast_mut()`; arithmetic `add`/`sub`/`byte_add`/`offset_from_unsigned`; addresses via `addr`/`with_addr`/`map_addr`; `NonNull` mirrors all of it; `ptr::dangling()` for aligned placeholders; compare function pointers with `ptr::fn_addr_eq`.

**Uninitialized memory** — `Box::new_uninit`, `new_uninit_slice`, `new_zeroed`; `Box::write`; `[const { MaybeUninit::uninit() }; N]`; slice-level `assume_init_*` and `write_*_of_slice`; array ↔ `MaybeUninit` conversions.

**Raw parts** — `Vec::into_raw_parts`/`from_raw_parts`, `Vec::into_parts`/`from_parts`, `Box::into_non_null`/`from_non_null`, `Box::as_mut_ptr`, `String::into_raw_parts`.

**Interior mutability / lazy** — `LazyLock`, `LazyCell`, `OnceLock::wait`, `Cell::update`, `UnsafeCell::replace`, `Atomic*::update`.

**Collections** — `get_disjoint_mut`, `extract_if`, `pop_if`, `push_mut`, `as_chunks`, `array_windows`, `as_array`, `Vec::from_fn`.

**Drop helpers** — `mem::DropGuard`, `Box::take`.

**Still from before 1.80 but often forgotten** — `Vec::spare_capacity_mut` (1.60), `thread::scope` (1.63), `OnceLock` (1.70), `pin!` (1.68), async fn in traits (1.75), pointer `byte_add` family (1.75), `Arc::unwrap_or_clone` (1.76), `offset_of!` (1.77), C-string literals `c"…"` (1.77), inline `const { }` (1.79).

## Still unstable in 1.100

Do not use these in code that must build on stable; say so if a user asks for them.

`gen` blocks · `async Drop` · `async fn` in `dyn Trait` · return-type notation · `&pin mut` / `pin_ergonomics` · reborrow traits · field projections · coroutines · safe transmute (`TransmuteFrom`) · `unsafe` fields · `#[may_dangle]` · `ptr_metadata` · `UniqueRc`/`UniqueArc` · `ThinBox` · `offset_of!` on enum variants · `const` traits · `generic_const_exprs` · `adt_const_params` · strict-provenance *lints* (`fuzzy_provenance_casts`, `lossy_provenance_casts`) · `Box::try_new` and the rest of `allocator_ext` (`new_uninit_in`, `pin_in`, allocator constructors for `String`/`Rc`/`Arc`/`VecDeque`/`HashMap`) · `OnceLock::get_or_try_init` · `MaybeUninit::array_assume_init`/`as_bytes` · `super let` · `deref` patterns · explicit tail calls · Polonius. `unsized_locals` was removed (1.89).

No Rust 2027 edition has been announced; 2024 is the latest edition.

## Behaviour changes to watch

When upgrading a compiler or edition, these can change what existing code *does* rather than whether it compiles:

- **Drop timing**: Edition 2024 `if let`/tail-expression temporaries; 1.91 pattern-binding drop order; 1.94 closure captures around patterns; 1.100 more precise closure captures in `if let`. Anything relying on a guard living "until the end of the block" through a temporary should bind it to a named variable.
- **Never-type fallback** (1.100, all editions): code that relied on `()` fallback in diverging generic calls may infer `!` and fail to compile or pick a different impl.
- **`pin!`** (1.97): no longer coerces `&mut T` arguments.
- **Deny-by-default lints** that used to pass: `deref_nullptr` (1.93), `dangerous_implicit_autorefs` (1.89), `uninhabited_static` (1.96), `aligned_fields_in_packed` (1.100), `static_mut_refs` (ed. 2024).
- **Null in "valid" pointers** (1.96): functions documented as needing a "valid" pointer never accept null, even for zero-size accesses, unless they say so.
- **`repr(transparent)`** (1.98): stricter about which extra fields count as trivial.
- **`Box` impls generalized over allocators** (1.100) can cause new type-inference ambiguities.
- **Debug assertions on raw pointer deref** (1.86): null dereferences that "worked" in debug builds now panic there.
