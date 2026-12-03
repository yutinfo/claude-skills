//! memlab — small, complete, Miri-verified building blocks.
//!
//! Every module is a template to adapt, not a dependency to import. Each one
//! isolates a single memory-management technique and states the invariant that
//! makes its `unsafe` sound. Run `cargo +nightly miri test` after any change.

pub mod arena;
pub mod ffi;
pub mod init;
pub mod linked_list;
pub mod my_arc;
pub mod my_vec;
pub mod self_ref;
pub mod slots;
pub mod spin_lock;
