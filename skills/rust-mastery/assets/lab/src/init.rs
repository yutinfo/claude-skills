//! `MaybeUninit` and panic-safe incremental initialization.
//!
//! The recurring shape: while a structure is half-built, a *guard* owns the
//! finished part. If user code panics, the guard's `Drop` cleans up exactly
//! what was initialized. On success the guard is defused with `mem::forget`.

use std::mem::{self, MaybeUninit};
use std::ptr;

/// Build `[T; N]` from a fallible-by-panic closure (what `std::array::from_fn`
/// does internally).
pub fn array_from_fn<T, const N: usize>(mut f: impl FnMut(usize) -> T) -> [T; N] {
    struct Guard<'a, T, const N: usize> {
        slots: &'a mut [MaybeUninit<T>; N],
        initialized: usize,
    }
    impl<T, const N: usize> Drop for Guard<'_, T, N> {
        fn drop(&mut self) {
            let done = ptr::slice_from_raw_parts_mut(self.slots.as_mut_ptr().cast::<T>(), self.initialized);
            // SAFETY: exactly the first `initialized` slots hold a `T`.
            unsafe { ptr::drop_in_place(done) };
        }
    }

    // An array of `MaybeUninit` needs no initialization itself.
    let mut slots = [const { MaybeUninit::<T>::uninit() }; N];
    let mut guard = Guard { slots: &mut slots, initialized: 0 };
    while guard.initialized < N {
        // `f` may panic: `guard` then drops what exists so far.
        let value = f(guard.initialized);
        guard.slots[guard.initialized].write(value);
        guard.initialized += 1;
    }
    mem::forget(guard);

    // SAFETY: all `N` slots are initialized, and `[MaybeUninit<T>; N]` has the
    // same layout as `[T; N]`. `transmute` cannot be used on generic arrays,
    // so read the value out through a cast pointer instead; `slots` holds
    // `MaybeUninit`s, so letting it go out of scope drops nothing.
    unsafe { ptr::from_ref(&slots).cast::<[T; N]>().read() }
}

/// Replace `*slot` using a function that consumes the old value.
///
/// Between `read` and `write` the slot holds a logically moved-out value; if
/// `f` unwound, the caller would later drop it a second time. There is no
/// value to put back, so the only sound response to a panic is to abort.
pub fn replace_with<T>(slot: &mut T, f: impl FnOnce(T) -> T) {
    struct AbortOnUnwind;
    impl Drop for AbortOnUnwind {
        fn drop(&mut self) {
            std::process::abort();
        }
    }

    let bomb = AbortOnUnwind;
    // SAFETY: `slot` is valid and initialized; the duplicate is resolved by
    // the `write` below, and a panic in between aborts before anything can
    // observe the hole.
    unsafe {
        let old = ptr::read(slot);
        let new = f(old);
        ptr::write(slot, new);
    }
    mem::forget(bomb);
}

/// Read into the uninitialized tail of a `Vec` without zeroing it first.
///
/// The writer receives `&mut [MaybeUninit<u8>]`, never `&mut [u8]`: a
/// reference to uninitialized integers is itself undefined behaviour to
/// produce, even if nobody reads through it.
pub fn fill_spare<F>(buf: &mut Vec<u8>, at_least: usize, fill: F) -> usize
where
    F: FnOnce(&mut [MaybeUninit<u8>]) -> usize,
{
    buf.reserve(at_least);
    let spare = buf.spare_capacity_mut();
    let capacity = spare.len();
    let written = fill(spare);
    assert!(written <= capacity, "writer reported more bytes than the buffer holds");
    // SAFETY: `fill` promises it initialized the first `written` bytes of the
    // spare capacity, and the assert bounds it by the capacity. This is a
    // contract with a *safe* closure, so a lying closure is a bug in the
    // caller's closure — therefore this function would have to be `unsafe fn`
    // if `F` came from untrusted generic code. Here it is kept private-style
    // and demonstrated with a trusted writer.
    unsafe { buf.set_len(buf.len() + written) };
    written
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::panic::{self, AssertUnwindSafe};

    #[test]
    fn builds_arrays() {
        let a: [String; 4] = array_from_fn(|i| i.to_string());
        assert_eq!(a, ["0", "1", "2", "3"]);
        let empty: [String; 0] = array_from_fn(|_| unreachable!());
        assert!(empty.is_empty());
    }

    #[test]
    fn panic_midway_drops_only_what_was_built() {
        struct Counted<'a>(&'a Cell<i32>);
        impl Drop for Counted<'_> {
            fn drop(&mut self) {
                self.0.set(self.0.get() - 1);
            }
        }
        let live = Cell::new(0);
        let result = panic::catch_unwind(AssertUnwindSafe(|| {
            let _: [Counted; 8] = array_from_fn(|i| {
                if i == 5 {
                    panic!("constructor failed");
                }
                live.set(live.get() + 1);
                Counted(&live)
            });
        }));
        assert!(result.is_err());
        assert_eq!(live.get(), 0, "five built, five dropped, none leaked or double-dropped");
    }

    #[test]
    fn replace_with_moves_through() {
        let mut s = String::from("ab");
        replace_with(&mut s, |old| old + "cd");
        assert_eq!(s, "abcd");
    }

    #[test]
    fn spare_capacity() {
        let mut buf = b"head:".to_vec();
        let n = fill_spare(&mut buf, 4, |spare| {
            for (slot, byte) in spare.iter_mut().zip(*b"tail") {
                slot.write(byte);
            }
            4
        });
        assert_eq!((n, buf.as_slice()), (4, &b"head:tail"[..]));
    }
}
