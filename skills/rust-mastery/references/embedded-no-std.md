# no_std and embedded memory

Contents: [the three tiers](#the-three-tiers) · [memory without a heap](#memory-without-a-heap) · [statics](#statics-and-global-state) · [heap on bare metal](#adding-a-heap) · [MMIO](#memory-mapped-io) · [interrupts](#interrupts-and-critical-sections) · [DMA and buffers](#dma-and-buffer-ownership) · [stack](#the-stack) · [panics](#panics-and-size) · [atomics](#atomics-on-small-targets) · [checklist](#checklist)

## The three tiers

| Tier | Attribute | You get | You lose |
|---|---|---|---|
| `core` only | `#![no_std]` | primitives, `Option`/`Result`, iterators, slices, `str`, `core::cell`, `core::sync::atomic`, `core::mem`, `core::ptr`, `core::fmt`, `core::ffi`, `core::error::Error` (1.81), `MaybeUninit`, `Pin`, futures | heap types, `std::io`, threads, `HashMap`, files, time, `println!` |
| `core` + `alloc` | plus `extern crate alloc;` and a `#[global_allocator]` | `Box`, `Vec`, `String`, `Rc`, `Arc` (needs pointer-width atomics), `BTreeMap`, `VecDeque`, `format!` | everything OS-backed; `HashMap` (use `hashbrown`) |
| `std` | default | everything | portability to bare metal |

Library crates: write `#![no_std]` unconditionally and add `extern crate std;` / `extern crate alloc;` behind features (`#![cfg_attr(not(feature = "std"), no_std)]` is the older equivalent). Check it really builds without std: `cargo check --target thumbv7em-none-eabihf` (a target with no std at all) — building for the host hides accidental `std` use through dependencies.

A `no_std` binary additionally needs `#![no_main]`, a `#[panic_handler]`, and an entry point from a runtime crate (`cortex-m-rt`, `riscv-rt`, `esp-hal`) plus a linker script (`memory.x`) describing FLASH and RAM.

## Memory without a heap

Everything has a size known at compile time and lives in a `static` or on the stack.

- **`heapless`** (≥ 0.9.4 — earlier versions have nine soundness advisories): `Vec<T, N>`, `String<N>`, `Deque<T, N>`, `IndexMap`, `spsc::Queue` (lock-free single-producer single-consumer, splits into `Producer`/`Consumer` for main ↔ ISR), `pool` allocators. Fallible `push` returns `Err(value)` when full — handle it, there is no growth.
- **`arrayvec`** (`ArrayVec<T, N>`, `ArrayString<N>`) — same idea, std-compatible too.
- Fixed arrays + a length; ring buffers; `core::fmt::Write` implemented on a fixed buffer for formatting without `alloc`.
- Object pools: `static POOL: [Slot; N]` with a free-list bitmap/atomic, handing out `&'static mut T` — a `Box` without a heap.
- Const generics (`struct Buf<const N: usize>`) to make capacities part of the type; `const fn` constructors so values can be placed in `static`s with no runtime init.
- `'static` buffers handed to drivers once: `static_cell::StaticCell<T>` — `CELL.init(value) -> &'static mut T` (panics if called twice; ≥ 2.1.1), or `cortex_m::singleton!`.

Where the bytes go: initialized `static` → `.data` (copied from flash to RAM at boot, costs both); zero-initialized `static` → `.bss` (RAM only); `const` and immutable `static` without interior mutability → `.rodata` in flash (no RAM). Prefer `static TABLE: [u16; 256] = …;` (flash) over building tables at runtime. A `static` containing `UnsafeCell`/atomics must live in RAM.

## Statics and global state

`static mut` is the C habit and is effectively deprecated: any reference to it is denied in edition 2024 because nothing stops two contexts (main and an interrupt) from creating aliasing `&mut`. Replacements, lightest first:

| Need | Use |
|---|---|
| Flag / counter shared with an ISR | `static X: AtomicBool/AtomicU32` |
| Value set once at init, read after | `static X: OnceCell`-like: `static_cell`, `once_cell::race`, or `critical_section::Mutex<OnceCell<T>>` |
| Mutable struct shared main ↔ ISR | `static X: critical_section::Mutex<RefCell<Option<T>>>` + `critical_section::with(|cs| X.borrow_ref_mut(cs))` |
| Exclusive `&'static mut` given to one owner | `StaticCell::init` |
| Data used by exactly one interrupt handler | RTIC `#[local]` resources / an Embassy task's own state — no locking at all |
| Raw access when you must | `&raw mut STATIC` → raw pointer, with a documented reason it is exclusive |

A `static` must be `Sync`. For a single-core MCU a type can be made `Sync` by guaranteeing all access happens with interrupts disabled — that is exactly what `critical_section::Mutex` encodes; do not hand-write `unsafe impl Sync` wrappers around `UnsafeCell` without the same guarantee.

Frameworks that manage this ownership for you: **RTIC** (priority-ceiling resource locking checked at compile time) and **Embassy** (async executor; tasks own their state, `embassy_sync` channels/mutexes/signals).

## Adding a heap

```rust,ignore
#![no_std]
extern crate alloc;
use embedded_alloc::LlffHeap as Heap;      // or TlsfHeap (feature "tlsf") for O(1), lower fragmentation

#[global_allocator]
static HEAP: Heap = Heap::empty();

fn init_heap() {
    // Call exactly once, before the first allocation.
    unsafe { embedded_alloc::init!(HEAP, 8 * 1024) }
}
```

(`embedded-alloc` 0.7; needs a `critical-section` implementation. Alternatives: `talc` 5.x — note its API was redesigned around `TalcLock`/`TalcCell` + a `Source`; `linked_list_allocator` ≥ 0.10.2.)

Consider before enabling a heap on a small device:
- **Fragmentation** has no MMU to hide behind; a long-running device can fail an allocation with plenty of total free memory. Mitigate: allocate everything at startup and never free; fixed-size pools; a bump arena reset per transaction; TLSF.
- **OOM** calls the alloc error handler → panic/abort. Use `try_reserve` and fallible constructors on paths that must survive.
- **Determinism**: allocation time is unbounded for list allocators — never allocate in an interrupt handler or hard-real-time path (the allocator's critical section also adds interrupt latency).
- Per-subsystem budgets via the `Allocator` trait (stable 1.100): `Vec<T, &Bump>`-style containers tied to a region.

Writing your own `GlobalAlloc`: see `allocation-layout.md`; on bare metal the lock must be a critical section or a spin lock that is never taken from an ISR.

## Memory-mapped I/O

Hardware registers are memory the compiler does not own: reads have side effects, values change on their own, and writes must not be elided or reordered.

- Use **`read_volatile` / `write_volatile`** on raw pointers. Never create `&T`/`&mut T` to a register block — a reference lets the compiler assume the value is stable, insert spurious reads, or remove "redundant" ones.
- Model a peripheral as a `#[repr(C)]` struct of register cells, accessed through a raw pointer with `&raw const (*p).reg` + volatile ops, or use a generated **PAC** (`svd2rust`, `chiptool`) / the `volatile-register` and `vcell` crates. Check offsets with `offset_of!` asserts against the datasheet.
- Address → pointer: `core::ptr::with_exposed_provenance_mut::<Regs>(0x4001_3800)` (or `0x… as *mut Regs`). MMIO is outside Rust's allocation model, so exposed provenance is the right tool; `ptr::without_provenance` would give a pointer that may not access anything.
- Read-modify-write (`reg |= BIT`) is three operations and races with interrupts — wrap in a critical section or use the device's atomic set/clear registers / bit-banding.
- Make the peripheral a **singleton** owned value (`Peripherals::take() -> Option<..>`): ownership then guarantees no two drivers configure the same pins, and passing `&mut uart` proves exclusive access with zero runtime cost. Typestate (`Pin<Output<PushPull>>`) encodes configuration in the type.
- Endianness and field packing: use explicit shifts/masks or `bitfield`-style crates, not `repr(packed)` struct overlays with references.

## Interrupts and critical sections

An interrupt handler is another thread that can preempt at any instruction: everything in `concurrency.md` about data races applies, even on one core.

- Sharing rules: data touched by both main code and an ISR needs an atomic, a critical section, or a lock-free queue. A plain `static` with `Cell` is a data race.
- `critical_section::with(|cs| …)` (crate 1.2.x — 1.3.0 was yanked) disables interrupts for the closure; keep it short — it is interrupt latency. The `cs` token proves you are inside one; `Mutex<RefCell<T>>::borrow(cs)`.
- Priority-based locking (RTIC) blocks only lower-priority handlers.
- Moving a peripheral into an ISR: store it in `static P: Mutex<RefCell<Option<Uart>>>`, `replace(Some(uart))` during init, then in the handler take a `&mut` inside a critical section — or move it into a handler-local `static` once on first entry.
- `heapless::spsc::Queue` split into producer/consumer is the standard lock-free ISR → main channel.
- No blocking, no allocation, no formatting-heavy logging in handlers; set a flag / push to a queue / wake a task and return. `defmt` for cheap deferred logging.
- Atomics with `Relaxed` are fine for single-core flag passing, but multi-word state still needs a critical section to be consistent.

## DMA and buffer ownership

DMA hardware writes memory behind the compiler's back *after* your function returns. The buffer must (1) not move, (2) not be freed, and (3) not be touched by Rust until the transfer ends.

- Use `&'static mut [u8]` buffers (from `StaticCell`/`singleton!`) and **move** them into a `Transfer` object; get them back from `transfer.wait()`. A stack buffer is unsound: `mem::forget(transfer)` would skip the "stop DMA" destructor and the frame would be reused while hardware still writes to it (the leak rule from `drop-panic-init.md`).
- `embedded-dma`'s `ReadBuffer`/`WriteBuffer` traits encode "stable address" (`StableDeref + 'static`).
- Insert `core::sync::atomic::compiler_fence(Ordering::SeqCst)` around starting/stopping transfers so buffer accesses are not reordered across them.
- Alignment/cache: some controllers need word-aligned or cache-line-aligned buffers (`#[repr(align(32))]`) and explicit cache flush/invalidate on Cortex-M7/A.

## The stack

- No guard page on most MCUs: overflow silently corrupts `.bss`/heap. Use `flip-link` (places the stack below RAM so overflow faults immediately), the MPU, or stack painting to measure high-water marks; `cargo-call-stack` for static analysis.
- Large arrays and big `async` futures are the usual culprits — put them in `static`s (Embassy tasks are statically allocated by the `#[embassy_executor::task]` macro for this reason).
- Avoid recursion; avoid large by-value returns (`[u8; 4096]`); formatting machinery (`core::fmt`) uses noticeable stack and flash.
- Each RTOS task/thread has its own fixed stack: size it from measurement.

## Panics and size

- A `#[panic_handler]` is mandatory: `panic-halt`, `panic-reset`, `panic-probe` (defmt), `panic-semihosting`. With `panic = "abort"` no unwinding tables and no `Drop` on panic.
- Panic paths pull in formatting code. For small flash: prefer `get`/checked ops returning `Option`/`Result` over indexing/`unwrap` in hot modules, `opt-level = "z"` or `"s"`, `lto = true`, `codegen-units = 1`, `panic = "abort"`; inspect with `cargo bloat` / `cargo size`.
- Integer overflow checks: decide per profile (`overflow-checks`), and use explicit `wrapping_*`/`checked_*` for protocol arithmetic.

## Atomics on small targets

- `thumbv6m` (Cortex-M0/M0+), `riscv32i`/`imc` without the A extension: load/store only, **no CAS** (`compare_exchange`, `fetch_add`, `swap` are missing), hence no `Arc` from `alloc`. Use **`portable-atomic`** (with the `critical-section` or `unsafe-assume-single-core` feature) and `portable-atomic-util::Arc`.
- No 64-bit atomics on most 32-bit MCUs: `#[cfg(target_has_atomic = "64")]` or `portable-atomic`.
- Multi-core MCUs (RP2040/RP2350, ESP32 dual-core): real parallelism — `critical-section` must take a cross-core lock, and memory orderings matter as on any SMP system.

## Checklist

- [ ] Builds for a real no-std target in CI, not just the host?
- [ ] No `static mut` references; every shared `static` is an atomic, a critical-section mutex, a `StaticCell`, or framework-managed?
- [ ] Every register access volatile, through raw pointers or a PAC — no references to MMIO?
- [ ] Everything shared with an interrupt protected, including read-modify-write sequences?
- [ ] DMA buffers `'static` and owned by the transfer for its whole duration?
- [ ] Heap (if any): initialized once before use, never used in ISRs, OOM behaviour decided, fragmentation plan?
- [ ] Stack usage measured or bounded; overflow detectable?
- [ ] Panic behaviour chosen deliberately; flash/RAM budget checked with `cargo size`?
- [ ] Target's atomic capabilities respected (`portable-atomic` where needed)?
- [ ] Logic that can run on the host is tested there (and under Miri) behind a HAL trait boundary (`embedded-hal` 1.0 traits)?
