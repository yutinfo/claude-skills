//! Fixed-capacity ring buffer used as the job queue in our worker pool.

use std::alloc::{alloc, dealloc, Layout};
use std::{mem, ptr, slice};

pub struct Ring<T> {
    buf: *mut T,
    cap: usize,
    head: usize,
    len: usize,
}

unsafe impl<T> Send for Ring<T> {}
unsafe impl<T> Sync for Ring<T> {}

impl<T> Ring<T> {
    pub fn with_capacity(cap: usize) -> Self {
        let layout = Layout::from_size_align(cap * mem::size_of::<T>(), mem::align_of::<T>()).unwrap();
        let buf = unsafe { alloc(layout) as *mut T };
        Ring { buf, cap, head: 0, len: 0 }
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn push(&mut self, value: T) -> Result<(), T> {
        if self.len == self.cap {
            return Err(value);
        }
        let idx = (self.head + self.len) % self.cap;
        unsafe {
            *self.buf.add(idx) = value;
        }
        self.len += 1;
        Ok(())
    }

    pub fn pop(&mut self) -> Option<T> {
        if self.len == 0 {
            return None;
        }
        let value = unsafe { ptr::read(self.buf.add(self.head)) };
        self.head = (self.head + 1) % self.cap;
        self.len -= 1;
        Some(value)
    }

    pub fn peek(&self) -> Option<&T> {
        if self.len == 0 {
            None
        } else {
            unsafe { Some(&*self.buf.add(self.head)) }
        }
    }

    /// Mutable access to two queued items at once (logical positions).
    pub fn get_two_mut(&mut self, a: usize, b: usize) -> (&mut T, &mut T) {
        unsafe {
            (
                &mut *self.buf.add((self.head + a) % self.cap),
                &mut *self.buf.add((self.head + b) % self.cap),
            )
        }
    }

    /// All queued items, oldest first.
    pub fn as_slice(&self) -> &[T] {
        unsafe { slice::from_raw_parts(self.buf.add(self.head), self.len) }
    }

    /// Replace every item with `f(item)`.
    pub fn map_in_place(&mut self, f: impl Fn(T) -> T) {
        for i in 0..self.len {
            unsafe {
                let slot = self.buf.add((self.head + i) % self.cap);
                let old = ptr::read(slot);
                ptr::write(slot, f(old));
            }
        }
    }
}

impl<T> Drop for Ring<T> {
    fn drop(&mut self) {
        unsafe {
            dealloc(self.buf as *mut u8, Layout::array::<T>(self.cap).unwrap());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fifo_order() {
        let mut r = Ring::with_capacity(4);
        r.push(1).unwrap();
        r.push(2).unwrap();
        assert_eq!(r.pop(), Some(1));
        assert_eq!(r.peek(), Some(&2));
        assert_eq!(r.len(), 1);
    }
}
