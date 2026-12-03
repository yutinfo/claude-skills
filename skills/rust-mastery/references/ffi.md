# FFI and memory across language boundaries

Contents: [the boundary rule](#the-boundary-rule) · [ABI-safe types](#abi-safe-types) · [ownership patterns](#ownership-patterns) · [strings](#strings) · [slices and buffers](#slices-and-buffers) · [callbacks](#callbacks-and-closures) · [panics and exceptions](#panics-exceptions-and-unwinding) · [threads](#threads-and-global-state) · [calling C](#calling-c-from-rust) · [C++](#c) · [Tauri](#tauri) · [Python](#python-pyo3) · [Node](#nodejs-napi-rs) · [WASM](#webassembly) · [checklist](#review-checklist)

Lab `assets/lab/src/ffi.rs` is a complete, Miri-tested C API demonstrating most of this file.

## The boundary rule

The other language knows nothing about ownership, lifetimes, aliasing, `Drop`, or panics. So at every boundary, **write down for each pointer**: who owns it, who frees it and with which function, how long it stays valid, whether it may be null, whether it may be used from other threads, and whether the callee may keep it after returning. That contract goes in the header/docs and in the `# Safety` section; the Rust side validates what it can (null, UTF-8, lengths) and trusts the rest explicitly.

Keep `unsafe` in a thin layer: raw `extern` declarations in one module (or a `-sys` crate), a safe idiomatic wrapper on top, and no raw pointers above that.

## ABI-safe types

| Rust | C | Notes |
|---|---|---|
| `i8…i64`, `u8…u64`, `f32`, `f64`, `usize`/`isize` | `int8_t…`, `float`, `double`, `size_t`/`ptrdiff_t` | fixed width — preferred |
| `core::ffi::{c_int, c_long, c_char, c_void, …}` | `int`, `long`, `char`, `void` | platform-dependent width/signedness (`c_char` is `u8` on ARM Linux, `i8` on x86) |
| `bool` | `bool`/`_Bool` | C must pass exactly 0 or 1 — otherwise UB; take `u8` from untrusted callers |
| `*const T`, `*mut T` | `const T*`, `T*` | may be null, dangling — check |
| `Option<&T>`, `Option<&mut T>`, `Option<NonNull<T>>`, `Option<Box<T>>` | nullable `T*` | guaranteed same ABI; `&T`/`Box<T>` alone promise non-null to the compiler — only use when the C side truly guarantees it |
| `Option<extern "C" fn(..)>` | nullable function pointer | bare `extern "C" fn` must never be null |
| `#[repr(C)] struct/union` | `struct`/`union` | field order as declared |
| `#[repr(C)]` / `#[repr(u8)]` fieldless enum | `enum` / integer | **receiving** an out-of-range value from C is UB — accept the integer type and convert with `TryFrom` |
| `#[repr(transparent)] struct W(T)` | same as `T` | newtypes for handles/ids |
| `[T; N]` inside a struct | `T[N]` | as a parameter C arrays decay to pointers — use `*const T` |

Not FFI-safe: `String`, `&str`, `Vec<T>`, `&[T]` (wide pointers), tuples, `repr(Rust)` structs/enums, `Box<dyn Trait>`, `char` (use `u32`), `i128` on some ABIs, zero-sized types. The `improper_ctypes` lints catch most of these — do not silence them.

Edition 2024 syntax:

```rust,ignore
unsafe extern "C" {
    pub safe fn abs(x: c_int) -> c_int;           // callable without unsafe
    pub unsafe fn strlen(s: *const c_char) -> usize;
    pub static environ: *const *const c_char;
}

#[unsafe(no_mangle)]
pub extern "C" fn mylib_version() -> u32 { 3 }
```

## Ownership patterns

**1. Opaque handle (Rust owns the type, C holds a pointer).** `Box::into_raw(Box::new(v))` out, `Box::from_raw(p)` back in exactly once. C declares `typedef struct Thing Thing;`. Borrow in other functions with `p.as_ref()` / `p.as_mut()` (turns null into `None`). For shared handles use `Arc::into_raw` / `Arc::from_raw` plus `Arc::increment_strong_count` for a "retain" function.

**2. Caller-allocated buffer (C owns, Rust fills).** `fn(buf: *mut u8, cap: usize, out_len: *mut usize) -> c_int` — write at most `cap`, report the needed length so the caller can retry. No cross-allocator frees at all; the most portable pattern.

**3. Rust-allocated return (Rust owns, C must give it back).** Return a pointer + provide `mylib_free_x(ptr)` that reconstructs and drops it. For a `Vec<T>`: return `(ptr, len, cap)` via `Vec::into_raw_parts` (1.93) or shrink to `Box<[T]>` first so only `(ptr, len)` are needed (`Box::into_raw(v.into_boxed_slice())`, rebuild with `Box::from_raw(ptr::slice_from_raw_parts_mut(ptr, len))`).

**4. Borrowed for the call.** The callee may read/write during the call and must not keep the pointer. Copy anything needed later (`CStr::to_owned`, `slice.to_vec()`).

**5. C-owned object used by Rust.** Wrap in a struct holding `NonNull<c_type>` whose `Drop` calls the C destructor; decide `Send`/`Sync` from the C library's thread-safety docs (default: neither).

Iron rules: memory is freed by the allocator that made it (Rust `Box` ↔ Rust free function; C `malloc` ↔ `libc::free`) — a DLL boundary on Windows may even have a different C heap per module. Every `into_raw` has exactly one matching `from_raw`. Never free on the Rust side something C still references.

## Strings

| Type | Is | Use |
|---|---|---|
| `&CStr` | borrowed, NUL-terminated, no interior NUL, *not* necessarily UTF-8 | view C strings: `unsafe { CStr::from_ptr(p) }` then `.to_str()` (validates) / `.to_string_lossy()` |
| `CString` | owned version | build strings for C: `CString::new(s)?` (fails on interior NUL); pass `.as_ptr()` |
| `c"literal"` | `&'static CStr` literal | constants |
| `OsStr`/`OsString`, `Path` | platform strings (bytes on Unix, WTF-8/UTF-16 on Windows) | file names; `OsStrExt::as_bytes` (Unix), `encode_wide` (Windows) |

- **Dangling temporary**: `let p = CString::new(s).unwrap().as_ptr();` frees the string at the `;` — `p` dangles. Bind the `CString` to a variable that outlives the call. (Lint `dangling_pointers_from_temporaries`, 1.84, catches this.)
- Returning a string to C: `CString::into_raw()` + a free function calling `CString::from_raw()` (which recomputes the length with `strlen` — C must not have changed it).
- Prefer explicit `(ptr, len)` pairs over NUL-termination for binary-safe data and to avoid `strlen` scans.
- Windows APIs: UTF-16, `Vec<u16>` with a trailing 0.

## Slices and buffers

- In: `unsafe { std::slice::from_raw_parts(ptr, len) }` requires `ptr` non-null **and aligned even when `len == 0`**, `len * size_of::<T>() <= isize::MAX`, memory initialized and not mutated for the lifetime you choose. C often passes `(NULL, 0)` — handle it: `if len == 0 { &[] } else { from_raw_parts(ptr, len) }`.
- The lifetime of a slice built from raw parts is whatever you write. Never return it with `'static` or store it; scope it to the call.
- Out: `out.write(v)` rather than `*out = v` for possibly-uninitialized destinations.
- Byte buffers from C may be unaligned for `T`: use `ptr::read_unaligned`, or `zerocopy`/`bytemuck` on `&[u8]` (they check alignment and size).
- Structs crossing by value must be `#[repr(C)]` on both sides with identical field types; check with `bindgen`-generated layout tests or `static_assertions` on `size_of`/`offset_of!`.

## Callbacks and closures

C callback APIs come as `(function pointer, void* user_data)`.

- **Stateless**: pass an `extern "C" fn`.
- **Rust closure for the duration of the call**: generic trampoline + `&mut F as *mut c_void` (lab `ffi.rs::for_each`) — no allocation.
- **Stored callback** (registered now, called later): `Box::into_raw(Box::new(closure))` as user data, a trampoline that casts back with `&*(data as *const F)`, and an unregister/destroy hook that `Box::from_raw`s it. Requires `F: 'static` (+ `Send` if called from another thread; + `Sync` if called concurrently). For `Box<dyn FnMut>` (a wide pointer) box it twice: `Box<Box<dyn FnMut()>>` → thin pointer.
- The trampoline must not unwind into C (next section) and must not assume which thread it runs on unless documented.

## Panics, exceptions and unwinding

- A Rust panic reaching the edge of an `extern "C"` function **aborts** the process (since 1.81; destructors of frames in between run first since 1.84). It is not UB, but it kills the host application — wrap entry points in `std::panic::catch_unwind` and convert to an error code (lab `ffi.rs::guard`). `catch_unwind` needs `UnwindSafe`; `AssertUnwindSafe(|| …)` is the usual override — then make sure state the closure touched is not left half-updated.
- `extern "C-unwind"` permits unwinding across the boundary in both directions (Rust panic through C++ frames, C++ exception through Rust frames — the latter cannot be caught by Rust code except as an opaque abort/`Err`). Use only when both sides are built for it.
- A foreign exception entering through plain `extern "C"` is **UB**. C++ code called from Rust must be `noexcept` at the boundary or declared `"C-unwind"`.
- `longjmp` over Rust frames that have destructors is UB. Keep frames between `setjmp` and `longjmp` free of `Drop` types (lua, libpng, libjpeg error handling).
- With `panic = "abort"` in the profile, `catch_unwind` catches nothing — every panic aborts.

## Threads and global state

- A handle is safe to use from several threads only if the Rust type is `Sync` — but C cannot see that. Document it; if the type is not `Sync`, either wrap it in a `Mutex` internally or state "one thread at a time".
- Thread-affine libraries (GUI toolkits, OpenGL contexts, some COM/JNI objects): keep the wrapper `!Send`.
- Library-global init: `OnceLock`/`LazyLock` rather than "call init() first" contracts.
- `errno` is thread-local: read it immediately after the failing call (`std::io::Error::last_os_error()`), before anything else can clobber it.
- `std::env::set_var` is `unsafe` in edition 2024 because C's `getenv` in another thread races with it.

## Calling C from Rust

- Generate declarations with **`bindgen`** (from headers, in `build.rs` or checked in) rather than writing them by hand; a mismatched signature is silent UB.
- Link with `#[link(name = "foo")]` or `cargo:rustc-link-lib` from `build.rs`; compile bundled C with the `cc` crate; discover system libs with `pkg-config`/`vcpkg`.
- Out-parameters: `MaybeUninit<T>` + `as_mut_ptr()`, `assume_init()` only on the success path.
- Variadics (`printf`): callable; arguments undergo C promotions (`f32` → `f64`, small ints → `c_int`). Defining C-variadic functions is stable since 1.99.
- Generate headers for the other direction with **`cbindgen`**.

## C++

Do not bind C++ by hand through `extern "C"` unless the API is already C. Use **`cxx`** (`#[cxx::bridge]`: shared structs, `UniquePtr<T>`, `SharedPtr<T>`, `CxxString`, `rust::Vec`, exceptions ↔ `Result`) — it generates both sides and statically checks the signature match. C++ objects are generally not memcpy-movable (self-pointers, vtables): hold them behind `UniquePtr` or `Pin<&mut T>`, never by value in a Rust struct. `autocxx` generates `cxx` bridges from headers.

## Tauri

(Tauri 2.x; verify names against the project's `Cargo.lock` version — the framework moves quickly.)

**Process model.** The Rust "core" process owns all native state; the WebView runs JavaScript in a separate process/context. There is **no shared memory**: every `invoke` argument and return value is serialized (JSON by default) and copied. Ownership never crosses — only copies and ids do.

- **State**: register once with `app.manage(value)` (or `Builder::manage`); retrieve in commands with `tauri::State<'_, T>`. Managed values need `Send + Sync + 'static`; Tauri stores them behind an `Arc`, so wrap mutable state in `Mutex`/`RwLock` yourself — `State<'_, Mutex<AppState>>` — not in another `Arc`.
- **Commands**: `#[tauri::command] fn name(args…) -> Result<T, E>` with `T: Serialize`, args `Deserialize`. `E` must be `Serialize` — implement it for your error enum (or map to `String`). Synchronous commands run on the main thread and block the UI; make anything slow `async`.
- **Async commands cannot borrow across the await from non-`'static` inputs.** Take owned arguments (`String`, not `&str`); when using `State<'_, T>` or other borrowed extractors in an `async` command, return `Result<_, _>` (a framework requirement). With `std::sync::Mutex` state, lock → copy out what you need → drop the guard → then `.await` (see `pin-async.md`); or use `tokio::sync::Mutex` if the guard must span an await.
- **Large or binary payloads**: JSON-encoding a `Vec<u8>` turns it into an array of numbers — slow and several times larger. Return `tauri::ipc::Response::new(bytes)` (received as `ArrayBuffer`), accept raw bodies with `tauri::ipc::Request`, serve files through a custom URI scheme protocol or the asset protocol, or write to disk and pass the path. For images/video never round-trip through base64 JSON.
- **Streaming**: `tauri::ipc::Channel<T>` passed as a command argument for ordered chunked delivery to one caller; `Emitter::emit` (`app.emit("event", payload)`) for broadcast events. Both copy and serialize per message — batch and throttle progress updates; an unthrottled emit loop floods the WebView and grows memory on the JS side.
- **Long-lived work**: `tauri::async_runtime::spawn` (tokio) with an owned `AppHandle` clone (`AppHandle` is cheap to clone, `Send + Sync`); keep `JoinHandle`s/cancellation tokens in managed state so windows closing or app exit can stop them. Resources (files, sockets, child processes, sidecars) should live in managed state keyed by an id the frontend holds — that is the opaque-handle pattern, with a `HashMap<u32, Resource>` or slot map instead of raw pointers.
- **Leaks to watch**: event listeners registered in JS (`listen`) and never unlistened on component unmount; per-window state not removed on `WindowEvent::Destroyed`; unbounded `Vec`/channel buffers fed by backend events; cloned `AppHandle`s held by tasks that never end.
- **Plugins/mobile**: Kotlin/Swift plugin calls are also message-passing with serialized payloads; same rules.

## Python (PyO3)

(PyO3 0.30: `Python::attach(|py| …)` replaces `with_gil`, `py.detach(|| …)` replaces `allow_threads`; `Bound<'py, T>` API.)

- Python objects are refcounted by the interpreter. `Bound<'py, T>` = a reference tied to the attached-thread token `'py`; `Py<T>` = an owned reference storable in Rust structs (`'static`, `Send`), re-bound with `.bind(py)`.
- `#[pyclass]` instances live on the Python heap; Rust access goes through runtime borrow checking (`PyRef`/`PyRefMut` — `RefCell` semantics, raises on conflict). Use `#[pyclass(frozen)]` + interior atomics/mutexes for shared immutable objects, especially on free-threaded Python where the GIL no longer serializes access.
- Converting `Vec<T>` ↔ `list` copies. For numeric arrays use the buffer protocol / `numpy` crate (`PyReadonlyArray`) for zero-copy views; a borrowed view must not outlive the owning Python object.
- Release the interpreter around long pure-Rust work (`py.detach`) — the closure must not touch Python objects.
- Reference cycles through Rust-held `Py<T>` need `__traverse__`/`__clear__` to be collectable.

## Node.js (napi-rs)

(napi 3.x.) JS values are handles valid only within the current call scope; persist with `Reference`/`ObjectRef`. `Buffer`/typed arrays give a `&[u8]`/`&mut [u8]` view of V8-owned memory valid during the call — copy before sending to another thread. Async work: `#[napi] async fn` (tokio) or `AsyncTask`; call back into JS from other threads only through `ThreadsafeFunction`. Exported `#[napi]` classes are owned by the JS GC — `Drop` runs at an unpredictable time (or never before exit); give resources an explicit `close()`.

## WebAssembly

Linear memory is one growable byte array owned by the module; the host sees it as an `ArrayBuffer`. `wasm-bindgen` copies strings and `Vec`s across by default. Zero-copy views (`Uint8Array::view`, `js_sys::…::view`) are invalidated the moment linear memory **grows** (any allocation can do it) — create, use, and drop the view without allocating in between. Exported structs are handles to Rust heap objects: JS must call `.free()` (or rely on `FinalizationRegistry`, which is not prompt). Memory never shrinks back to the OS. Default allocator is `dlmalloc`; panics abort (`panic = "abort"`), so `Drop`-based cleanup after a panic does not happen.

## Review checklist

- [ ] Every `extern` signature matches the C declaration exactly (generated, not hand-typed)?
- [ ] Every pointer parameter: null handled? alignment? length paired and overflow-checked? validity duration documented?
- [ ] Every allocation: which side frees it, with which function — and is there exactly one free on every path including errors?
- [ ] Enums/bools received from foreign code validated before becoming Rust enums/`bool`?
- [ ] No reference (`&T`/`&mut T`/`Box<T>`) in a signature unless non-null + valid + aliasing rules are truly guaranteed by the caller?
- [ ] No panic can cross the boundary (`catch_unwind` or proven panic-free)? No foreign exception can enter?
- [ ] Callbacks: user data lifetime ≥ registration lifetime; thread it runs on known; `Send`/`Sync` bounds match?
- [ ] `Send`/`Sync` of wrapper types justified by the foreign library's documentation?
- [ ] Tested with ASan (covers the C side too — Miri cannot run foreign code) and under Valgrind/LSan for leaks?
