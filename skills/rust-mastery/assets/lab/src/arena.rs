//! A chunked bump arena: allocate many values with one lifetime, free them all
//! at once. Shows manual alignment, provenance-preserving pointer arithmetic,
//! and how a `&self -> &mut T` API can be sound.
//!
//! Why `alloc(&self) -> &mut T` is sound: every call returns a *disjoint*
//! region that is never handed out again, chunks are never moved or freed
//! while the arena is borrowed, and the returned borrow keeps the arena alive.
//!
//! Destructors are **not** run — `alloc` rejects types that need `Drop` at
//! compile time, so nothing can leak a resource by accident.
//!
//! ```compile_fail
//! use memlab::arena::Arena;
//! let escaped;
//! {
//!     let arena = Arena::new();
//!     escaped = arena.alloc(1u32);
//! } // arena dropped here while still borrowed
//! println!("{escaped}");
//! ```

use std::alloc::{self, Layout};
use std::cell::{Cell, RefCell};
use std::mem;
use std::ptr::NonNull;

const CHUNK_ALIGN: usize = 16;
const FIRST_CHUNK: usize = 1024;

struct Chunk {
    start: NonNull<u8>,
    layout: Layout,
}

pub struct Arena {
    /// Full chunks plus the current one (last). Only touched on the slow path.
    chunks: RefCell<Vec<Chunk>>,
    /// Bump cursor into the current chunk. `cursor <= end`, both derived from
    /// the current chunk's `start` so they carry its provenance.
    cursor: Cell<*mut u8>,
    end: Cell<*mut u8>,
}

impl Arena {
    pub fn new() -> Self {
        Self {
            chunks: RefCell::new(Vec::new()),
            cursor: Cell::new(std::ptr::null_mut()),
            end: Cell::new(std::ptr::null_mut()),
        }
    }

    /// Bytes reserved from the system allocator so far.
    pub fn reserved_bytes(&self) -> usize {
        self.chunks.borrow().iter().map(|c| c.layout.size()).sum()
    }

    /// Carve `layout` out of the current chunk, or return `None` if it does
    /// not fit.
    fn try_bump(&self, layout: Layout) -> Option<NonNull<u8>> {
        let cursor = self.cursor.get();
        let addr = cursor.addr();
        let aligned = addr.checked_next_multiple_of(layout.align())?;
        let new_addr = aligned.checked_add(layout.size())?;
        if cursor.is_null() || new_addr > self.end.get().addr() {
            return None;
        }
        // `with_addr` keeps the chunk's provenance; building the pointer from
        // a bare integer would not be allowed to access the allocation.
        self.cursor.set(cursor.with_addr(new_addr));
        NonNull::new(cursor.with_addr(aligned))
    }

    #[cold]
    fn new_chunk(&self, min: Layout) {
        let mut chunks = self.chunks.borrow_mut();
        let prev = chunks.last().map_or(FIRST_CHUNK / 2, |c| c.layout.size());
        // Room for the request even after worst-case alignment padding.
        let needed = min.size().checked_add(min.align()).expect("arena overflow");
        let size = prev.saturating_mul(2).max(needed);
        let layout = Layout::from_size_align(size, CHUNK_ALIGN).expect("arena overflow");
        // SAFETY: `size >= FIRST_CHUNK > 0`.
        let ptr = unsafe { alloc::alloc(layout) };
        let Some(start) = NonNull::new(ptr) else { alloc::handle_alloc_error(layout) };
        chunks.push(Chunk { start, layout });
        self.cursor.set(start.as_ptr());
        // SAFETY: one-past-the-end of the allocation just made.
        self.end.set(unsafe { start.as_ptr().add(size) });
    }

    fn alloc_layout(&self, layout: Layout) -> NonNull<u8> {
        if let Some(p) = self.try_bump(layout) {
            return p;
        }
        self.new_chunk(layout);
        self.try_bump(layout).expect("fresh chunk fits the request")
    }

    /// Move `value` into the arena.
    #[allow(clippy::mut_from_ref)] // sound: see module docs
    pub fn alloc<T>(&self, value: T) -> &mut T {
        const { assert!(!mem::needs_drop::<T>(), "Arena never runs destructors") };
        let slot = self.alloc_layout(Layout::new::<T>()).cast::<T>();
        // SAFETY: `slot` is aligned for `T`, valid for `size_of::<T>()` bytes,
        // and disjoint from every other region this arena has handed out. The
        // memory lives until `self` is dropped, which the returned borrow
        // prevents.
        unsafe {
            slot.write(value);
            &mut *slot.as_ptr()
        }
    }

    /// Copy a slice into the arena.
    #[allow(clippy::mut_from_ref)]
    pub fn alloc_slice_copy<T: Copy>(&self, src: &[T]) -> &mut [T] {
        let dst = self.alloc_layout(Layout::for_value(src)).cast::<T>();
        // SAFETY: `dst` is aligned and valid for `src.len()` `T`s, freshly
        // carved (so it cannot overlap `src`), and `T: Copy` means a bitwise
        // copy is a valid duplicate.
        unsafe {
            dst.copy_from_nonoverlapping(NonNull::from(src).cast::<T>(), src.len());
            std::slice::from_raw_parts_mut(dst.as_ptr(), src.len())
        }
    }

    #[allow(clippy::mut_from_ref)]
    pub fn alloc_str(&self, s: &str) -> &mut str {
        let bytes = self.alloc_slice_copy(s.as_bytes());
        // SAFETY: byte-for-byte copy of valid UTF-8.
        unsafe { std::str::from_utf8_unchecked_mut(bytes) }
    }
}

impl Default for Arena {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for Arena {
    fn drop(&mut self) {
        for chunk in self.chunks.get_mut().drain(..) {
            // SAFETY: each chunk was allocated with exactly this layout and is
            // freed once; `&mut self` proves no arena borrow is still alive.
            unsafe { alloc::dealloc(chunk.start.as_ptr(), chunk.layout) };
        }
    }
}

// `Arena` is automatically `!Sync` (Cell/RefCell) and `!Send` (raw pointers).
// SAFETY: it owns its chunks outright and holds no thread-affine state, so
// moving the whole arena to another thread is fine. Sharing is not.
unsafe impl Send for Arena {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_stay_put_across_chunk_growth() {
        let arena = Arena::new();
        let first = arena.alloc(7u64);
        let mut refs = Vec::new();
        for i in 0..2000u64 {
            refs.push(arena.alloc(i));
        }
        *first += 1;
        assert_eq!(*first, 8);
        assert!(refs.iter().enumerate().all(|(i, r)| **r == i as u64));
        assert!(arena.reserved_bytes() >= 2000 * 8);
    }

    #[test]
    fn mixed_alignment_and_oversized() {
        #[derive(Clone, Copy)]
        #[repr(align(128))]
        struct Big([u8; 128]);

        let arena = Arena::new();
        let a = arena.alloc(1u8);
        let b = arena.alloc(Big([9; 128]));
        let c = arena.alloc(2u8);
        let huge = arena.alloc_slice_copy(&[3u32; 5000]);
        assert_eq!((b as *const Big).addr() % 128, 0);
        assert_eq!((*a, b.0[127], *c, huge[4999]), (1, 9, 2, 3));
    }

    #[test]
    fn strings_and_graph_nodes() {
        // Cyclic structure with plain references: everything shares the arena
        // lifetime, so no Rc/Weak is needed.
        struct Node<'a> {
            name: &'a str,
            next: Cell<Option<&'a Node<'a>>>,
        }
        // `Cell<Option<&T>>` has no drop glue, so `Node` is arena-compatible
        // (it does not even need to be `Copy`).

        let arena = Arena::new();
        let a: &Node = arena.alloc(Node { name: arena.alloc_str("a"), next: Cell::new(None) });
        let b: &Node = arena.alloc(Node { name: arena.alloc_str("b"), next: Cell::new(Some(a)) });
        a.next.set(Some(b));
        assert_eq!(a.next.get().unwrap().next.get().unwrap().name, "a");
    }
}
