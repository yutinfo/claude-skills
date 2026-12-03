//! A self-referential type made sound with `Pin`.
//!
//! `window` points into `storage`, a field stored *inline* in the same struct.
//! Moving the struct would leave `window` pointing at the old location, so the
//! type opts out of `Unpin` and is only ever handed out behind `Pin`.
//!
//! (If the pointee lived on the heap — e.g. a pointer into a `String`'s
//! buffer — moving the struct would not move the bytes, and `Pin` would be
//! unnecessary. Check which case you are in before reaching for `Pin`.)
//!
//! Invariants:
//! 1. After `new`, `window` points to `len` initialized bytes inside
//!    `self.storage`, and the value never moves again (pinning guarantee).
//! 2. `window` is derived from a pointer to the whole pinned allocation and
//!    is re-derived after every write through `Pin<&mut Self>`, so it is
//!    never used after a conflicting unique borrow.

use std::marker::PhantomPinned;
use std::pin::Pin;
use std::ptr;

pub struct Ring {
    storage: [u8; 32],
    window: *const u8,
    len: usize,
    _pinned: PhantomPinned,
}

impl Ring {
    pub fn new(bytes: &[u8]) -> Pin<Box<Self>> {
        assert!(bytes.len() <= 32);
        let mut storage = [0; 32];
        storage[..bytes.len()].copy_from_slice(bytes);

        let mut this = Box::pin(Self { storage, window: ptr::null(), len: bytes.len(), _pinned: PhantomPinned });
        // Only now does `storage` have its final address.
        Self::refresh(this.as_mut());
        this
    }

    /// Re-derive `window` from the current (stable) address of `storage`.
    fn refresh(self: Pin<&mut Self>) {
        // SAFETY: we do not move out of the reference; we only assign a
        // `Copy` field in place.
        let this = unsafe { self.get_unchecked_mut() };
        this.window = (&raw const this.storage).cast::<u8>();
    }

    pub fn window(self: Pin<&Self>) -> &[u8] {
        // SAFETY: invariant 1 — `window` points at `len` initialized bytes of
        // our own pinned storage; the borrow of `self` keeps them alive and
        // unmodified.
        unsafe { std::slice::from_raw_parts(self.window, self.len) }
    }

    pub fn push(mut self: Pin<&mut Self>, byte: u8) {
        // SAFETY: nothing is moved out; fields are updated in place.
        let this = unsafe { self.as_mut().get_unchecked_mut() };
        assert!(this.len < 32, "ring full");
        this.storage[this.len] = byte;
        this.len += 1;
        // The write above went through a unique borrow that invalidates the
        // old `window` under the aliasing rules; derive a fresh one.
        Self::refresh(self);
    }

    /// The self-pointer really does target our own storage.
    pub fn is_consistent(self: Pin<&Self>) -> bool {
        ptr::eq(self.window, self.storage.as_ptr())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pinned_value_keeps_its_window() {
        let mut ring = Ring::new(b"abc");
        assert_eq!(ring.as_ref().window(), b"abc");
        ring.as_mut().push(b'd');
        assert_eq!(ring.as_ref().window(), b"abcd");

        // Moving the *box* moves the pointer, not the pinned value.
        let moved = ring;
        let boxed: Vec<_> = vec![moved];
        assert!(boxed[0].as_ref().is_consistent());
        assert_eq!(boxed[0].as_ref().window(), b"abcd");
    }

    #[test]
    fn stack_pinning() {
        // `pin!` pins to the current stack frame without allocating. It needs
        // an already-constructed value, so build an un-windowed Ring first.
        let ring = Ring { storage: [7; 32], window: ptr::null(), len: 2, _pinned: PhantomPinned };
        let mut ring = std::pin::pin!(ring);
        Ring::refresh(ring.as_mut());
        assert_eq!(ring.as_ref().window(), [7, 7]);
    }
}
