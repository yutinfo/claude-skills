//! A doubly linked deque with raw pointers: `Box::into_raw` / `Box::from_raw`
//! ownership hand-off, `NonNull`, variance and auto traits by hand.
//!
//! Invariants:
//! 1. Every node reachable from `head`/`tail` was created by `Box::into_raw`
//!    and is owned by this list alone.
//! 2. `head.prev == None`, `tail.next == None`, and the `prev`/`next` links
//!    are mutually consistent; `len` counts the nodes.
//!
//! The list never creates a `&mut Node` that overlaps a pointer it will use
//! later — it stays in raw-pointer land and only materializes references to
//! the `elem` field. That is what keeps it valid under Stacked/Tree Borrows.

use std::marker::PhantomData;
use std::ptr::NonNull;

type Link<T> = Option<NonNull<Node<T>>>;

struct Node<T> {
    prev: Link<T>,
    next: Link<T>,
    elem: T,
}

pub struct Deque<T> {
    head: Link<T>,
    tail: Link<T>,
    len: usize,
    /// Tells drop check and auto-trait inference that we own boxed nodes.
    _owns: PhantomData<Box<Node<T>>>,
}

// SAFETY: the list owns its nodes uniquely (invariant 1), like `Vec<Box<T>>`.
unsafe impl<T: Send> Send for Deque<T> {}
// SAFETY: `&Deque<T>` only exposes `&T`.
unsafe impl<T: Sync> Sync for Deque<T> {}

impl<T> Deque<T> {
    pub const fn new() -> Self {
        Self { head: None, tail: None, len: 0, _owns: PhantomData }
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn push_front(&mut self, elem: T) {
        let node = NonNull::from(Box::leak(Box::new(Node { prev: None, next: self.head, elem })));
        match self.head {
            // SAFETY: `old` is a live node owned by the list; we hold `&mut self`.
            Some(old) => unsafe { (*old.as_ptr()).prev = Some(node) },
            None => self.tail = Some(node),
        }
        self.head = Some(node);
        self.len += 1;
    }

    pub fn push_back(&mut self, elem: T) {
        let node = NonNull::from(Box::leak(Box::new(Node { prev: self.tail, next: None, elem })));
        match self.tail {
            // SAFETY: as in `push_front`.
            Some(old) => unsafe { (*old.as_ptr()).next = Some(node) },
            None => self.head = Some(node),
        }
        self.tail = Some(node);
        self.len += 1;
    }

    pub fn pop_front(&mut self) -> Option<T> {
        let node = self.head?;
        // SAFETY: `node` came from `Box::leak` and is unlinked below, so the
        // `Box` we rebuild is the unique owner.
        let boxed = unsafe { Box::from_raw(node.as_ptr()) };
        self.head = boxed.next;
        match self.head {
            // SAFETY: `next` is a live node distinct from the one just boxed.
            Some(next) => unsafe { (*next.as_ptr()).prev = None },
            None => self.tail = None,
        }
        self.len -= 1;
        Some(boxed.elem)
    }

    pub fn pop_back(&mut self) -> Option<T> {
        let node = self.tail?;
        // SAFETY: as in `pop_front`.
        let boxed = unsafe { Box::from_raw(node.as_ptr()) };
        self.tail = boxed.prev;
        match self.tail {
            // SAFETY: `prev` is a live node distinct from the one just boxed.
            Some(prev) => unsafe { (*prev.as_ptr()).next = None },
            None => self.head = None,
        }
        self.len -= 1;
        Some(boxed.elem)
    }

    pub fn front(&self) -> Option<&T> {
        // SAFETY: live node; the returned borrow is tied to `&self`, during
        // which no mutation can happen.
        self.head.map(|n| unsafe { &(*n.as_ptr()).elem })
    }

    pub fn back_mut(&mut self) -> Option<&mut T> {
        // SAFETY: live node; `&mut self` makes the borrow unique.
        self.tail.map(|n| unsafe { &mut (*n.as_ptr()).elem })
    }

    pub fn iter(&self) -> Iter<'_, T> {
        Iter { front: self.head, back: self.tail, remaining: self.len, _list: PhantomData }
    }

    pub fn iter_mut(&mut self) -> IterMut<'_, T> {
        IterMut { front: self.head, back: self.tail, remaining: self.len, _list: PhantomData }
    }
}

impl<T> Default for Deque<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> Drop for Deque<T> {
    fn drop(&mut self) {
        // Iterative on purpose: a recursive drop of a long list overflows the
        // stack. If an element's destructor panics, the rest of the nodes leak.
        while self.pop_front().is_some() {}
    }
}

pub struct Iter<'a, T> {
    front: Link<T>,
    back: Link<T>,
    remaining: usize,
    _list: PhantomData<&'a Deque<T>>,
}

impl<'a, T> Iterator for Iter<'a, T> {
    type Item = &'a T;
    fn next(&mut self) -> Option<&'a T> {
        if self.remaining == 0 {
            return None;
        }
        self.remaining -= 1;
        let node = self.front?;
        // SAFETY: the list is borrowed shared for `'a`, so the node is live
        // and not mutated for that long.
        unsafe {
            self.front = (*node.as_ptr()).next;
            Some(&(*node.as_ptr()).elem)
        }
    }
}

impl<'a, T> DoubleEndedIterator for Iter<'a, T> {
    fn next_back(&mut self) -> Option<&'a T> {
        if self.remaining == 0 {
            return None;
        }
        self.remaining -= 1;
        let node = self.back?;
        // SAFETY: as in `next`.
        unsafe {
            self.back = (*node.as_ptr()).prev;
            Some(&(*node.as_ptr()).elem)
        }
    }
}

/// `PhantomData<&'a mut Deque<T>>` makes this invariant in `T` and
/// exclusive for `'a`. `remaining` is what guarantees each element is yielded
/// at most once, so the `&mut T`s never alias even when iterating from both
/// ends.
pub struct IterMut<'a, T> {
    front: Link<T>,
    back: Link<T>,
    remaining: usize,
    _list: PhantomData<&'a mut Deque<T>>,
}

impl<'a, T> Iterator for IterMut<'a, T> {
    type Item = &'a mut T;
    fn next(&mut self) -> Option<&'a mut T> {
        if self.remaining == 0 {
            return None;
        }
        self.remaining -= 1;
        let node = self.front?;
        // SAFETY: exclusive borrow of the list for `'a`; each node is visited
        // once (see struct docs), and only the `elem` field is borrowed, so
        // later link reads through raw pointers do not conflict.
        unsafe {
            self.front = (*node.as_ptr()).next;
            Some(&mut (*node.as_ptr()).elem)
        }
    }
}

impl<'a, T> DoubleEndedIterator for IterMut<'a, T> {
    fn next_back(&mut self) -> Option<&'a mut T> {
        if self.remaining == 0 {
            return None;
        }
        self.remaining -= 1;
        let node = self.back?;
        // SAFETY: as in `next`.
        unsafe {
            self.back = (*node.as_ptr()).prev;
            Some(&mut (*node.as_ptr()).elem)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_ends() {
        let mut d = Deque::new();
        d.push_back(2);
        d.push_back(3);
        d.push_front(1);
        assert_eq!(d.iter().copied().collect::<Vec<_>>(), [1, 2, 3]);
        assert_eq!(d.iter().rev().copied().collect::<Vec<_>>(), [3, 2, 1]);
        *d.back_mut().unwrap() = 30;
        assert_eq!(d.pop_back(), Some(30));
        assert_eq!(d.pop_front(), Some(1));
        assert_eq!(d.front(), Some(&2));
        assert_eq!(d.pop_front(), Some(2));
        assert_eq!(d.pop_front(), None);
        assert!(d.is_empty());
    }

    #[test]
    fn iter_mut_from_both_ends_holds_all_borrows_at_once() {
        let mut d = Deque::new();
        for i in 0..5 {
            d.push_back(String::from_utf8(vec![b'a' + i]).unwrap());
        }
        let mut it = d.iter_mut();
        let mut held = Vec::new();
        while let Some(front) = it.next() {
            held.push(front);
            if let Some(back) = it.next_back() {
                held.push(back);
            }
        }
        // All five `&mut String` are alive simultaneously — Miri checks that
        // none of them alias.
        for s in &mut held {
            s.push('!');
        }
        assert_eq!(d.iter().map(String::as_str).collect::<Vec<_>>(), ["a!", "b!", "c!", "d!", "e!"]);
    }

    #[test]
    fn long_list_drops_without_recursion() {
        let mut d = Deque::new();
        let n = if cfg!(miri) { 2_000 } else { 200_000 };
        for i in 0..n {
            d.push_back(Box::new(i));
        }
        assert_eq!(d.len(), n);
    }
}
