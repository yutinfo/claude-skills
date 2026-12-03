//! A spin lock with an RAII guard: `UnsafeCell`, atomics, and the reasoning
//! behind `Send`/`Sync` bounds.
//!
//! A real program should use `std::sync::Mutex` (or `parking_lot`); spinning
//! wastes CPU and inverts priorities. The value here is the shape: interior
//! mutability + an atomic protocol + a guard whose lifetime *is* the critical
//! section.

use std::cell::UnsafeCell;
use std::ops::{Deref, DerefMut};
use std::sync::atomic::{AtomicBool, Ordering};

pub struct SpinLock<T> {
    locked: AtomicBool,
    value: UnsafeCell<T>,
}

// SAFETY: the lock hands out `&mut T` to one thread at a time, which is the
// same as sending the `T` back and forth — so `T: Send` is required and
// sufficient. `T: Sync` is NOT required: no two threads ever hold `&T`
// simultaneously.
unsafe impl<T: Send> Sync for SpinLock<T> {}
// `Send` is derived automatically: `UnsafeCell<T>: Send` when `T: Send`.

impl<T> SpinLock<T> {
    pub const fn new(value: T) -> Self {
        Self { locked: AtomicBool::new(false), value: UnsafeCell::new(value) }
    }

    pub fn lock(&self) -> Guard<'_, T> {
        // `Acquire` pairs with the `Release` in `Guard::drop`: everything the
        // previous holder wrote to `value` happens-before our accesses.
        while self.locked.compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed).is_err() {
            // Wait on a cheap relaxed load instead of hammering the cache
            // line with failed writes.
            while self.locked.load(Ordering::Relaxed) {
                std::hint::spin_loop();
            }
        }
        Guard { lock: self }
    }

    /// No locking needed: `&mut self` is already proof of exclusive access.
    pub fn get_mut(&mut self) -> &mut T {
        self.value.get_mut()
    }

    pub fn into_inner(self) -> T {
        self.value.into_inner()
    }
}

pub struct Guard<'a, T> {
    lock: &'a SpinLock<T>,
}

// The auto traits would be wrong here: `Guard` contains `&SpinLock<T>`, which
// is `Sync` whenever `T: Send`, yet `&Guard` gives out `&T`.
// SAFETY: sharing a guard shares `&T`, so that needs `T: Sync`.
unsafe impl<T: Sync> Sync for Guard<'_, T> {}

impl<T> Deref for Guard<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        // SAFETY: the existence of the guard proves the lock is held.
        unsafe { &*self.lock.value.get() }
    }
}

impl<T> DerefMut for Guard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: lock held, and `&mut self` makes this the only access.
        unsafe { &mut *self.lock.value.get() }
    }
}

impl<T> Drop for Guard<'_, T> {
    fn drop(&mut self) {
        self.lock.locked.store(false, Ordering::Release);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;

    #[test]
    fn counts_under_contention() {
        let lock = SpinLock::new(Vec::new());
        let per_thread = if cfg!(miri) { 20 } else { 10_000 };
        thread::scope(|s| {
            for t in 0..4 {
                let lock = &lock;
                s.spawn(move || {
                    for i in 0..per_thread {
                        lock.lock().push(t * per_thread + i);
                    }
                });
            }
        });
        let mut all = lock.into_inner();
        all.sort_unstable();
        assert!(all.iter().copied().eq(0..4 * per_thread));
    }
}
