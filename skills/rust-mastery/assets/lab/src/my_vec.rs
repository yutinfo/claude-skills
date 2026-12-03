//! A growable array from raw allocation: `Layout`, `alloc`/`realloc`/`dealloc`,
//! zero-sized types, drop glue, and panic safety.
//!
//! Invariants (everything `unsafe` below leans on these):
//! 1. `ptr` is dangling-but-aligned when `cap == 0` or `T` is zero-sized;
//!    otherwise it points to a live allocation of `Layout::array::<T>(cap)`.
//! 2. Elements `0..len` are initialized; `len..cap` are not.
//! 3. `len <= cap`. For zero-sized `T`, `cap == usize::MAX` and nothing is
//!    ever allocated.

use std::alloc::{self, Layout};
use std::marker::PhantomData;
use std::mem;
use std::ops::{Deref, DerefMut};
use std::ptr::{self, NonNull};

pub struct MyVec<T> {
    ptr: NonNull<T>,
    cap: usize,
    len: usize,
    /// "We own `T`s": makes auto traits and variance follow `T`.
    /// (`NonNull<T>` is already covariant; drop check is covered by `impl Drop`.)
    _owns: PhantomData<T>,
}

// SAFETY: `MyVec<T>` owns its elements uniquely, exactly like `Box<[T]>`;
// sending or sharing it sends or shares the `T`s and nothing else.
unsafe impl<T: Send> Send for MyVec<T> {}
// SAFETY: see above — `&MyVec<T>` only hands out `&T`.
unsafe impl<T: Sync> Sync for MyVec<T> {}

impl<T> MyVec<T> {
    const IS_ZST: bool = mem::size_of::<T>() == 0;

    pub const fn new() -> Self {
        Self {
            ptr: NonNull::dangling(),
            cap: if Self::IS_ZST { usize::MAX } else { 0 },
            len: 0,
            _owns: PhantomData,
        }
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn capacity(&self) -> usize {
        self.cap
    }

    /// Layout of the current allocation, or `None` if nothing was allocated.
    fn current_layout(&self) -> Option<Layout> {
        if Self::IS_ZST || self.cap == 0 {
            None
        } else {
            // Cannot fail: this exact layout was validated when allocating.
            Some(Layout::array::<T>(self.cap).unwrap())
        }
    }

    fn grow(&mut self) {
        // For a ZST, cap is usize::MAX, so reaching here means len overflowed.
        assert!(!Self::IS_ZST, "capacity overflow");

        let new_cap = if self.cap == 0 { 4 } else { self.cap.checked_mul(2).expect("capacity overflow") };
        // `Layout::array` rejects sizes above `isize::MAX`, which is the rule
        // every allocation and every `ptr::add` depends on.
        let new_layout = Layout::array::<T>(new_cap).expect("capacity overflow");

        let new_ptr = match self.current_layout() {
            // SAFETY: `new_layout` has non-zero size (T is not a ZST, new_cap >= 4).
            None => unsafe { alloc::alloc(new_layout) },
            // SAFETY: `ptr` was allocated by this allocator with `old_layout`
            // (invariant 1), and the new size is non-zero and <= isize::MAX.
            Some(old_layout) => unsafe {
                alloc::realloc(self.ptr.as_ptr().cast::<u8>(), old_layout, new_layout.size())
            },
        };

        // On failure the old block is still valid and still owned by `self`,
        // so diverging here leaves `self` consistent.
        let Some(new_ptr) = NonNull::new(new_ptr.cast::<T>()) else {
            alloc::handle_alloc_error(new_layout)
        };
        self.ptr = new_ptr;
        self.cap = new_cap;
    }

    pub fn push(&mut self, value: T) {
        if self.len == self.cap {
            self.grow();
        }
        // SAFETY: `len < cap`, so the slot is in bounds and uninitialized;
        // `write` does not drop the old (garbage) contents.
        unsafe { self.ptr.add(self.len).write(value) };
        self.len += 1;
    }

    pub fn pop(&mut self) -> Option<T> {
        if self.len == 0 {
            return None;
        }
        self.len -= 1;
        // SAFETY: slot `len` was initialized and is now outside `0..len`, so
        // reading it out transfers ownership without a double drop.
        Some(unsafe { self.ptr.add(self.len).read() })
    }

    pub fn insert(&mut self, index: usize, value: T) {
        assert!(index <= self.len, "index out of bounds");
        if self.len == self.cap {
            self.grow();
        }
        // SAFETY: `index <= len < cap`. Source and destination ranges are in
        // bounds; `copy` is memmove so overlap is fine. No user code runs
        // between the shift and the write, so no panic can observe the
        // duplicated slot.
        unsafe {
            let slot = self.ptr.add(index);
            ptr::copy(slot.as_ptr(), slot.as_ptr().add(1), self.len - index);
            slot.write(value);
        }
        self.len += 1;
    }

    pub fn remove(&mut self, index: usize) -> T {
        assert!(index < self.len, "index out of bounds");
        // SAFETY: `index < len`, so the slot is initialized; after reading it
        // the tail is shifted down over it and `len` shrinks by one, so every
        // element is still owned exactly once.
        unsafe {
            self.len -= 1;
            let slot = self.ptr.add(index);
            let value = slot.read();
            ptr::copy(slot.as_ptr().add(1), slot.as_ptr(), self.len - index);
            value
        }
    }

    pub fn truncate(&mut self, new_len: usize) {
        if new_len >= self.len {
            return;
        }
        let tail = ptr::slice_from_raw_parts_mut(
            // SAFETY: `new_len < len <= cap`, in bounds of the allocation.
            unsafe { self.ptr.as_ptr().add(new_len) },
            self.len - new_len,
        );
        // Shrink *before* running destructors. If a `Drop` panics, the
        // remaining tail elements leak (safe) instead of being dropped again
        // when `self` is dropped during unwinding (double free).
        self.len = new_len;
        // SAFETY: the tail elements were initialized and are no longer
        // reachable through `self`.
        unsafe { ptr::drop_in_place(tail) };
    }

    pub fn clear(&mut self) {
        self.truncate(0);
    }
}

impl<T> Default for MyVec<T> {
    fn default() -> Self {
        Self::new()
    }
}

/// Frees a buffer on scope exit — including exit by unwinding. Declared before
/// the elements are dropped so the allocation is released even if an element
/// destructor panics. (Miri's leak checker caught the version without it.)
struct FreeBuf<T>(NonNull<T>, usize);

impl<T> Drop for FreeBuf<T> {
    fn drop(&mut self) {
        if mem::size_of::<T>() != 0 && self.1 != 0 {
            // SAFETY: allocated by this allocator with exactly this layout,
            // and the owner hands it over exactly once.
            unsafe { alloc::dealloc(self.0.as_ptr().cast::<u8>(), Layout::array::<T>(self.1).unwrap()) };
        }
    }
}

impl<T> Drop for MyVec<T> {
    fn drop(&mut self) {
        let _free = FreeBuf(self.ptr, self.cap);
        self.clear();
    }
}

impl<T> Deref for MyVec<T> {
    type Target = [T];
    fn deref(&self) -> &[T] {
        // SAFETY: `ptr` is non-null and aligned even when dangling, and
        // `0..len` is initialized (invariant 2).
        unsafe { std::slice::from_raw_parts(self.ptr.as_ptr(), self.len) }
    }
}

impl<T> DerefMut for MyVec<T> {
    fn deref_mut(&mut self) -> &mut [T] {
        // SAFETY: as in `deref`, plus `&mut self` guarantees uniqueness.
        unsafe { std::slice::from_raw_parts_mut(self.ptr.as_ptr(), self.len) }
    }
}

/// Owning iterator: takes over the allocation, yields elements by value, and
/// drops whatever was not consumed.
pub struct IntoIter<T> {
    buf: NonNull<T>,
    cap: usize,
    pos: usize,
    len: usize,
    _owns: PhantomData<T>,
}

impl<T> IntoIterator for MyVec<T> {
    type Item = T;
    type IntoIter = IntoIter<T>;
    fn into_iter(self) -> IntoIter<T> {
        // `ManuallyDrop` instead of `mem::forget`: the fields are read out of
        // a value that is still considered live, and no destructor can run
        // if something below were to panic.
        let this = mem::ManuallyDrop::new(self);
        IntoIter { buf: this.ptr, cap: this.cap, pos: 0, len: this.len, _owns: PhantomData }
    }
}

impl<T> Iterator for IntoIter<T> {
    type Item = T;
    fn next(&mut self) -> Option<T> {
        if self.pos == self.len {
            return None;
        }
        // SAFETY: `pos < len`, the slot is initialized and is read exactly
        // once because `pos` advances past it.
        let value = unsafe { self.buf.add(self.pos).read() };
        self.pos += 1;
        Some(value)
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let n = self.len - self.pos;
        (n, Some(n))
    }
}

impl<T> Drop for IntoIter<T> {
    fn drop(&mut self) {
        // The guard frees the buffer even if an element destructor panics.
        let _free = FreeBuf(self.buf, self.cap);

        let rest = ptr::slice_from_raw_parts_mut(
            // SAFETY: `pos <= len <= cap`, in bounds.
            unsafe { self.buf.as_ptr().add(self.pos) },
            self.len - self.pos,
        );
        self.pos = self.len;
        // SAFETY: `pos..len` are the initialized elements not yet yielded.
        unsafe { ptr::drop_in_place(rest) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::panic::{self, AssertUnwindSafe};
    use std::rc::Rc;

    #[test]
    fn push_pop_grow() {
        let mut v = MyVec::new();
        for i in 0..100 {
            v.push(i.to_string());
        }
        assert_eq!(v.len(), 100);
        assert_eq!(v[42], "42");
        assert_eq!(v.pop().as_deref(), Some("99"));
        v.insert(0, "front".into());
        assert_eq!(v.remove(1), "0");
        assert_eq!(v[0], "front");
        v.truncate(10);
        assert_eq!(v.len(), 10);
    }

    #[test]
    fn zero_sized_types_never_allocate() {
        let mut v = MyVec::new();
        for _ in 0..1000 {
            v.push(());
        }
        assert_eq!(v.len(), 1000);
        assert_eq!(v.capacity(), usize::MAX);
        assert_eq!(v.into_iter().count(), 1000);
    }

    #[test]
    fn over_aligned_elements() {
        #[repr(align(64))]
        #[derive(Debug, PartialEq)]
        struct Wide(u8);
        let mut v = MyVec::new();
        for i in 0..9 {
            v.push(Wide(i));
        }
        assert!(v.iter().all(|w| (w as *const Wide).addr().is_multiple_of(64)));
        assert_eq!(v[8], Wide(8));
    }

    #[test]
    fn into_iter_drops_the_rest() {
        let live = Rc::new(());
        let mut v = MyVec::new();
        for _ in 0..8 {
            v.push(live.clone());
        }
        let mut it = v.into_iter();
        drop(it.next());
        drop(it.next());
        assert_eq!(Rc::strong_count(&live), 7);
        drop(it);
        assert_eq!(Rc::strong_count(&live), 1);
    }

    #[test]
    fn panicking_destructor_does_not_double_drop() {
        struct Bomb<'a>(&'a Cell<u32>, bool);
        impl Drop for Bomb<'_> {
            fn drop(&mut self) {
                self.0.set(self.0.get() + 1);
                if self.1 {
                    panic!("boom");
                }
            }
        }
        let drops = Cell::new(0);
        let mut v = MyVec::new();
        v.push(Bomb(&drops, false));
        v.push(Bomb(&drops, true));
        v.push(Bomb(&drops, false));
        let result = panic::catch_unwind(AssertUnwindSafe(|| drop(v)));
        assert!(result.is_err());
        // `drop_in_place` on a slice keeps dropping the remaining elements
        // after one panics, so all three ran exactly once — never twice.
        assert_eq!(drops.get(), 3);
    }
}
