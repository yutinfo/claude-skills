//! Generational slots: the fully safe answer to "I need pointers between
//! objects that can be removed". Handles are `Copy` integers, so graphs,
//! back-references and cycles need no `Rc`, no lifetimes and no `unsafe`.
//!
//! A stale handle (its slot was freed, maybe reused) is detected by the
//! generation counter and yields `None` instead of aliasing a new occupant —
//! use-after-free becomes a recoverable lookup miss.

/// Opaque handle. 8 bytes; `Option<Key>` is also 8 bytes thanks to the
/// `NonZero` niche.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct Key {
    index: u32,
    generation: std::num::NonZeroU32,
}

enum Slot<T> {
    Occupied { generation: std::num::NonZeroU32, value: T },
    /// `next_free` threads an intrusive free list through the vacant slots.
    Vacant { generation: std::num::NonZeroU32, next_free: Option<u32> },
}

pub struct Slots<T> {
    slots: Vec<Slot<T>>,
    free_head: Option<u32>,
    len: usize,
}

impl<T> Slots<T> {
    pub const fn new() -> Self {
        Self { slots: Vec::new(), free_head: None, len: 0 }
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn insert(&mut self, value: T) -> Key {
        self.len += 1;
        if let Some(index) = self.free_head {
            let slot = &mut self.slots[index as usize];
            let Slot::Vacant { generation, next_free } = *slot else {
                unreachable!("free list points at an occupied slot")
            };
            self.free_head = next_free;
            *slot = Slot::Occupied { generation, value };
            Key { index, generation }
        } else {
            let index = u32::try_from(self.slots.len()).expect("more than u32::MAX slots");
            let generation = std::num::NonZeroU32::MIN;
            self.slots.push(Slot::Occupied { generation, value });
            Key { index, generation }
        }
    }

    pub fn remove(&mut self, key: Key) -> Option<T> {
        let slot = self.slots.get_mut(key.index as usize)?;
        match slot {
            Slot::Occupied { generation, .. } if *generation == key.generation => {
                // A slot whose generation would wrap is retired (never put
                // back on the free list) so an ancient handle can never match.
                let next = generation.checked_add(1);
                let vacant = Slot::Vacant {
                    generation: next.unwrap_or(*generation),
                    next_free: self.free_head,
                };
                let Slot::Occupied { value, .. } = std::mem::replace(slot, vacant) else { unreachable!() };
                if next.is_some() {
                    self.free_head = Some(key.index);
                }
                self.len -= 1;
                Some(value)
            }
            _ => None,
        }
    }

    pub fn get(&self, key: Key) -> Option<&T> {
        match self.slots.get(key.index as usize)? {
            Slot::Occupied { generation, value } if *generation == key.generation => Some(value),
            _ => None,
        }
    }

    pub fn get_mut(&mut self, key: Key) -> Option<&mut T> {
        match self.slots.get_mut(key.index as usize)? {
            Slot::Occupied { generation, value } if *generation == key.generation => Some(value),
            _ => None,
        }
    }

    /// Two distinct elements mutably at once — the safe replacement for
    /// "I need `&mut` to two nodes of my graph".
    pub fn get_pair_mut(&mut self, a: Key, b: Key) -> Option<(&mut T, &mut T)> {
        if a.index == b.index {
            return None;
        }
        let [x, y] = self.slots.get_disjoint_mut([a.index as usize, b.index as usize]).ok()?;
        match (x, y) {
            (Slot::Occupied { generation: ga, value: va }, Slot::Occupied { generation: gb, value: vb })
                if *ga == a.generation && *gb == b.generation =>
            {
                Some((va, vb))
            }
            _ => None,
        }
    }
}

impl<T> Default for Slots<T> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stale_keys_miss_instead_of_aliasing() {
        let mut s = Slots::new();
        let a = s.insert("a");
        let b = s.insert("b");
        assert_eq!(s.remove(a), Some("a"));
        let c = s.insert("c"); // reuses a's slot
        assert_eq!(c.index, a.index);
        assert_eq!(s.get(a), None, "old handle must not see the new occupant");
        assert_eq!((s.get(b), s.get(c)), (Some(&"b"), Some(&"c")));
        assert_eq!(s.remove(a), None);
        assert_eq!(s.len(), 2);
    }

    #[test]
    fn cyclic_graph_without_rc() {
        struct Node {
            name: &'static str,
            peers: Vec<Key>,
        }
        let mut g = Slots::new();
        let a = g.insert(Node { name: "a", peers: vec![] });
        let b = g.insert(Node { name: "b", peers: vec![a] });
        g.get_mut(a).unwrap().peers.push(b);

        let (na, nb) = g.get_pair_mut(a, b).unwrap();
        std::mem::swap(&mut na.name, &mut nb.name);
        assert_eq!(g.get(g.get(a).unwrap().peers[0]).unwrap().name, "a");

        g.remove(b);
        // The dangling edge is a harmless miss.
        assert!(g.get(g.get(a).unwrap().peers[0]).is_none());
        assert_eq!(std::mem::size_of::<Option<Key>>(), 8);
    }
}
