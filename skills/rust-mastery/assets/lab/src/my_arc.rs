//! Atomic reference counting with weak pointers, from scratch.
//!
//! Layout: one heap block `{ strong, weak, value }`.
//! - `strong` = number of `MyArc`s. When it reaches 0 the *value* is dropped.
//! - `weak`   = number of `MyWeak`s, plus 1 held collectively by all the
//!   strong pointers. When it reaches 0 the *block* is freed.
//!
//! That "+1" is what lets `MyWeak::drop` and the last `MyArc::drop` race
//! without either freeing a block the other still reads.

use std::cell::UnsafeCell;
use std::mem::ManuallyDrop;
use std::ops::Deref;
use std::ptr::NonNull;
use std::sync::atomic::{self, AtomicUsize, Ordering};

struct Inner<T> {
    strong: AtomicUsize,
    weak: AtomicUsize,
    /// `ManuallyDrop` because the value dies before the block does;
    /// `UnsafeCell` because that drop (and `get_mut`) happens through `&Inner`.
    value: UnsafeCell<ManuallyDrop<T>>,
}

pub struct MyArc<T> {
    inner: NonNull<Inner<T>>,
}

pub struct MyWeak<T> {
    inner: NonNull<Inner<T>>,
}

// SAFETY: an `MyArc<T>` can be cloned to another thread and dropped there
// (needs `T: Send`, the last owner drops the value) and gives `&T` to every
// holder (needs `T: Sync`). Both bounds are required for both traits.
unsafe impl<T: Send + Sync> Send for MyArc<T> {}
// SAFETY: as above.
unsafe impl<T: Send + Sync> Sync for MyArc<T> {}
// SAFETY: a weak pointer can be upgraded, so the same reasoning applies.
unsafe impl<T: Send + Sync> Send for MyWeak<T> {}
// SAFETY: as above.
unsafe impl<T: Send + Sync> Sync for MyWeak<T> {}

/// Counts above this mean someone is leaking clones in a loop; abort before
/// the counter can wrap to zero and cause a use-after-free.
const MAX_REFCOUNT: usize = isize::MAX as usize;

impl<T> MyArc<T> {
    pub fn new(value: T) -> Self {
        let inner = Box::new(Inner {
            strong: AtomicUsize::new(1),
            weak: AtomicUsize::new(1),
            value: UnsafeCell::new(ManuallyDrop::new(value)),
        });
        Self { inner: NonNull::from(Box::leak(inner)) }
    }

    fn inner(&self) -> &Inner<T> {
        // SAFETY: the block stays allocated while any strong or weak pointer
        // exists, and `self` is one.
        unsafe { self.inner.as_ref() }
    }

    pub fn strong_count(this: &Self) -> usize {
        this.inner().strong.load(Ordering::Relaxed)
    }

    pub fn downgrade(this: &Self) -> MyWeak<T> {
        let mut n = this.inner().weak.load(Ordering::Relaxed);
        loop {
            // `usize::MAX` is the "locked by get_mut" sentinel.
            if n == usize::MAX {
                std::hint::spin_loop();
                n = this.inner().weak.load(Ordering::Relaxed);
                continue;
            }
            assert!(n < MAX_REFCOUNT, "weak count overflow");
            // `Acquire` on success pairs with the `Release` unlock in `get_mut`.
            match this.inner().weak.compare_exchange_weak(n, n + 1, Ordering::Acquire, Ordering::Relaxed) {
                Ok(_) => return MyWeak { inner: this.inner },
                Err(seen) => n = seen,
            }
        }
    }

    /// `Some` only if this is the one and only pointer of either kind.
    pub fn get_mut(this: &mut Self) -> Option<&mut T> {
        // Lock the weak count so no `downgrade` can slip in between the two
        // checks. `Acquire` sees any `Release` decrement from `MyWeak::drop`.
        if this.inner().weak.compare_exchange(1, usize::MAX, Ordering::Acquire, Ordering::Relaxed).is_err() {
            return None;
        }
        let unique = this.inner().strong.load(Ordering::Relaxed) == 1;
        this.inner().weak.store(1, Ordering::Release);
        if !unique {
            return None;
        }
        // An `Arc` that was dropped on another thread did so with `Release`;
        // match it so we observe everything that thread did to the value.
        atomic::fence(Ordering::Acquire);
        // SAFETY: strong == 1 and weak == 1 (just the implicit one), so no
        // other pointer exists and none can be created while we hold
        // `&mut this`.
        unsafe { Some(&mut *this.inner().value.get()) }
    }
}

impl<T> Deref for MyArc<T> {
    type Target = T;
    fn deref(&self) -> &T {
        // SAFETY: a live `MyArc` keeps strong > 0, so the value is not dropped.
        unsafe { &*self.inner().value.get() }
    }
}

impl<T> Clone for MyArc<T> {
    fn clone(&self) -> Self {
        // `Relaxed` is enough: we already hold a reference, so the count
        // cannot hit zero concurrently, and no data is being synchronized.
        if self.inner().strong.fetch_add(1, Ordering::Relaxed) > MAX_REFCOUNT {
            std::process::abort();
        }
        Self { inner: self.inner }
    }
}

impl<T> Drop for MyArc<T> {
    fn drop(&mut self) {
        // `Release` so the final dropper (below) sees all our uses of `T`.
        if self.inner().strong.fetch_sub(1, Ordering::Release) != 1 {
            return;
        }
        atomic::fence(Ordering::Acquire);
        // SAFETY: strong just hit 0, so no `&T` remains and `upgrade` can no
        // longer succeed; the value is dropped exactly once, here.
        unsafe { ManuallyDrop::drop(&mut *self.inner().value.get()) };
        // Release the implicit weak reference; this frees the block if no
        // real `MyWeak` is left.
        drop(MyWeak { inner: self.inner });
    }
}

impl<T> MyWeak<T> {
    fn inner(&self) -> &Inner<T> {
        // SAFETY: weak > 0 while `self` exists, so the block is allocated.
        unsafe { self.inner.as_ref() }
    }

    pub fn upgrade(&self) -> Option<MyArc<T>> {
        let mut n = self.inner().strong.load(Ordering::Relaxed);
        loop {
            // Never resurrect: 0 -> 1 would revive an already-dropped value.
            if n == 0 {
                return None;
            }
            assert!(n < MAX_REFCOUNT, "strong count overflow");
            match self.inner().strong.compare_exchange_weak(n, n + 1, Ordering::Relaxed, Ordering::Relaxed) {
                Ok(_) => return Some(MyArc { inner: self.inner }),
                Err(seen) => n = seen,
            }
        }
    }
}

impl<T> Clone for MyWeak<T> {
    fn clone(&self) -> Self {
        if self.inner().weak.fetch_add(1, Ordering::Relaxed) > MAX_REFCOUNT {
            std::process::abort();
        }
        Self { inner: self.inner }
    }
}

impl<T> Drop for MyWeak<T> {
    fn drop(&mut self) {
        if self.inner().weak.fetch_sub(1, Ordering::Release) != 1 {
            return;
        }
        atomic::fence(Ordering::Acquire);
        // SAFETY: weak hit 0, which includes the strong side's implicit
        // reference, so nobody can reach the block. The value was already
        // dropped (it is `ManuallyDrop`, so the `Box` drop will not touch it).
        unsafe { drop(Box::from_raw(self.inner.as_ptr())) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;
    use std::thread;

    static DROPS: AtomicUsize = AtomicUsize::new(0);
    struct Noisy(u32);
    impl Drop for Noisy {
        fn drop(&mut self) {
            DROPS.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[test]
    fn value_dies_with_last_strong_block_with_last_weak() {
        let a = MyArc::new(Noisy(5));
        let w = MyArc::downgrade(&a);
        let b = w.upgrade().expect("still alive");
        assert_eq!(MyArc::strong_count(&a), 2);
        drop(a);
        assert_eq!(b.0, 5);
        let before = DROPS.load(Ordering::Relaxed);
        drop(b);
        assert_eq!(DROPS.load(Ordering::Relaxed), before + 1);
        assert!(w.upgrade().is_none());
    }

    #[test]
    fn get_mut_requires_uniqueness() {
        let mut a = MyArc::new(String::from("x"));
        MyArc::get_mut(&mut a).unwrap().push('y');
        let w = MyArc::downgrade(&a);
        assert!(MyArc::get_mut(&mut a).is_none(), "a weak pointer could upgrade");
        drop(w);
        let b = a.clone();
        assert!(MyArc::get_mut(&mut a).is_none());
        drop(b);
        assert_eq!(MyArc::get_mut(&mut a).map(|s| s.as_str()), Some("xy"));
    }

    #[test]
    fn threads_race_clone_upgrade_drop() {
        let a = MyArc::new(AtomicUsize::new(0));
        let w = MyArc::downgrade(&a);
        let rounds = if cfg!(miri) { 30 } else { 5_000 };
        thread::scope(|s| {
            for _ in 0..3 {
                let (a, w) = (a.clone(), w.clone());
                s.spawn(move || {
                    for _ in 0..rounds {
                        let strong = a.clone();
                        if let Some(up) = w.upgrade() {
                            up.fetch_add(1, Ordering::Relaxed);
                        }
                        drop(MyArc::downgrade(&strong));
                    }
                });
            }
        });
        assert_eq!(a.load(Ordering::Relaxed), 3 * rounds);
        drop(a);
        assert!(w.upgrade().is_none());
    }
}
