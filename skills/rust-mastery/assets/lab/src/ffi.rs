//! A C ABI around a Rust type: opaque handles, strings in both directions,
//! callbacks with user data, and panics stopped at the boundary.
//!
//! Ownership contract (this is what goes in the C header's comments):
//! - `memlab_counter_new` returns an owned handle; release it with
//!   `memlab_counter_free` exactly once. `NULL` is accepted and ignored.
//! - `memlab_counter_describe` returns an owned C string; release it with
//!   `memlab_string_free`, never with C `free` — the allocators may differ.
//! - Borrowed pointers passed in (`label`) are only read during the call.
//! - No function unwinds into the caller; failures are reported as codes.

use std::ffi::{CStr, CString, c_char, c_int, c_void};
use std::panic::{self, AssertUnwindSafe};
use std::ptr;

pub struct Counter {
    label: String,
    hits: Vec<u64>,
}

pub const MEMLAB_OK: c_int = 0;
pub const MEMLAB_ERR_NULL: c_int = -1;
pub const MEMLAB_ERR_UTF8: c_int = -2;
pub const MEMLAB_ERR_PANIC: c_int = -3;

/// Run `body`, converting a panic into an error code. Unwinding out of an
/// `extern "C"` function aborts the process, so every entry point that runs
/// non-trivial code goes through here.
fn guard(body: impl FnOnce() -> c_int) -> c_int {
    panic::catch_unwind(AssertUnwindSafe(body)).unwrap_or(MEMLAB_ERR_PANIC)
}

/// Create a counter. Returns `NULL` if `label` is `NULL` or not UTF-8.
///
/// # Safety
/// `label` must be `NULL` or point to a NUL-terminated string that stays
/// valid and unmodified for the duration of the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn memlab_counter_new(label: *const c_char) -> *mut Counter {
    if label.is_null() {
        return ptr::null_mut();
    }
    // SAFETY: non-null and NUL-terminated per this function's contract.
    let label = unsafe { CStr::from_ptr(label) };
    let Ok(label) = label.to_str() else { return ptr::null_mut() };
    // Copy the borrowed string: the caller may free theirs after we return.
    Box::into_raw(Box::new(Counter { label: label.to_owned(), hits: Vec::new() }))
}

/// Destroy a counter.
///
/// # Safety
/// `counter` must be `NULL` or a handle from `memlab_counter_new` that has
/// not been freed, with no other use of it in progress on any thread.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn memlab_counter_free(counter: *mut Counter) {
    if !counter.is_null() {
        // SAFETY: the handle came from `Box::into_raw` and, per the contract,
        // ownership returns to us here exactly once.
        drop(unsafe { Box::from_raw(counter) });
    }
}

/// Record a hit.
///
/// # Safety
/// `counter` must be `NULL` or a live handle not used concurrently.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn memlab_counter_hit(counter: *mut Counter, value: u64) -> c_int {
    // SAFETY: live, exclusively used handle per the contract. `as_mut` turns
    // the null case into `None` instead of UB.
    let Some(counter) = (unsafe { counter.as_mut() }) else { return MEMLAB_ERR_NULL };
    guard(|| {
        counter.hits.push(value);
        MEMLAB_OK
    })
}

/// Write the number of hits to `*out`.
///
/// # Safety
/// `counter` must be `NULL` or a live handle; `out` must be `NULL` or valid
/// for writing one `usize` (it may be uninitialized).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn memlab_counter_len(counter: *const Counter, out: *mut usize) -> c_int {
    // SAFETY: live handle per the contract.
    let Some(counter) = (unsafe { counter.as_ref() }) else { return MEMLAB_ERR_NULL };
    if out.is_null() {
        return MEMLAB_ERR_NULL;
    }
    // SAFETY: `out` is valid for writes. `write` (not `*out = ..`) because the
    // destination may be uninitialized and must not be read or dropped.
    unsafe { out.write(counter.hits.len()) };
    MEMLAB_OK
}

/// Return a newly allocated description, or `NULL` on failure.
///
/// # Safety
/// `counter` must be `NULL` or a live handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn memlab_counter_describe(counter: *const Counter) -> *mut c_char {
    // SAFETY: live handle per the contract.
    let Some(counter) = (unsafe { counter.as_ref() }) else { return ptr::null_mut() };
    let text = format!("{}: {} hits", counter.label, counter.hits.len());
    // An interior NUL cannot be represented; report failure rather than truncate.
    CString::new(text).map_or(ptr::null_mut(), CString::into_raw)
}

/// Free a string returned by this library.
///
/// # Safety
/// `s` must be `NULL` or a pointer from `memlab_counter_describe` that has not
/// been freed, and whose length has not been changed by the caller.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn memlab_string_free(s: *mut c_char) {
    if !s.is_null() {
        // SAFETY: produced by `CString::into_raw`, ownership returns once.
        drop(unsafe { CString::from_raw(s) });
    }
}

/// Call `callback(user_data, value)` for every hit; stop early if it returns
/// non-zero and return that value.
///
/// # Safety
/// `counter` must be `NULL` or a live handle. `callback` must be safe to call
/// with `user_data` and must not unwind or free/mutate the counter.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn memlab_counter_for_each(
    counter: *const Counter,
    callback: Option<unsafe extern "C" fn(user_data: *mut c_void, value: u64) -> c_int>,
    user_data: *mut c_void,
) -> c_int {
    // SAFETY: live handle per the contract.
    let Some(counter) = (unsafe { counter.as_ref() }) else { return MEMLAB_ERR_NULL };
    // `Option<extern fn>` is the FFI-safe nullable function pointer.
    let Some(callback) = callback else { return MEMLAB_ERR_NULL };
    for &value in &counter.hits {
        // SAFETY: the caller vouches for `callback` + `user_data`.
        let rc = unsafe { callback(user_data, value) };
        if rc != 0 {
            return rc;
        }
    }
    MEMLAB_OK
}

/// Safe Rust wrapper showing the other direction: passing a Rust closure
/// through a C callback + `void*` pair.
pub fn for_each(counter: &Counter, mut f: impl FnMut(u64) -> bool) {
    /// # Safety
    /// `user_data` must be a valid, exclusive `*mut F` for the duration of
    /// the call — exactly what `erase` below produces.
    unsafe extern "C" fn trampoline<F: FnMut(u64) -> bool>(user_data: *mut c_void, value: u64) -> c_int {
        // SAFETY: `user_data` is the `&mut F` passed below, alive for the
        // whole `memlab_counter_for_each` call and not otherwise used.
        let f = unsafe { &mut *user_data.cast::<F>() };
        // A panic must not cross the C frames between us and `for_each`.
        match panic::catch_unwind(AssertUnwindSafe(|| f(value))) {
            Ok(true) => 0,
            Ok(false) => 1,
            Err(_) => MEMLAB_ERR_PANIC,
        }
    }

    // Monomorphized per closure type, so the trampoline knows what
    // `user_data` really is. Works for closures of any size, no boxing.
    fn erase<F: FnMut(u64) -> bool>(f: &mut F) -> (unsafe extern "C" fn(*mut c_void, u64) -> c_int, *mut c_void) {
        (trampoline::<F>, ptr::from_mut(f).cast())
    }

    let (callback, user_data) = erase(&mut f);
    // SAFETY: `counter` is a valid reference; the trampoline upholds the
    // callback contract (no unwinding, does not touch the counter).
    unsafe { memlab_counter_for_each(counter, Some(callback), user_data) };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn full_lifecycle_through_the_c_api() {
        // SAFETY: each call follows the documented contract, in order.
        unsafe {
            let c = memlab_counter_new(c"clicks".as_ptr());
            assert!(!c.is_null());
            for v in [3, 5, 8] {
                assert_eq!(memlab_counter_hit(c, v), MEMLAB_OK);
            }

            let mut len = std::mem::MaybeUninit::<usize>::uninit();
            assert_eq!(memlab_counter_len(c, len.as_mut_ptr()), MEMLAB_OK);
            assert_eq!(len.assume_init(), 3);

            let s = memlab_counter_describe(c);
            assert_eq!(CStr::from_ptr(s).to_str().unwrap(), "clicks: 3 hits");
            memlab_string_free(s);

            let mut seen = Vec::new();
            for_each(&*c, |v| {
                seen.push(v);
                v < 5
            });
            assert_eq!(seen, [3, 5]);

            memlab_counter_free(c);
        }
    }

    #[test]
    fn null_and_invalid_inputs_are_errors_not_ub() {
        // SAFETY: nulls and a valid C string are all within the contracts.
        unsafe {
            assert!(memlab_counter_new(ptr::null()).is_null());
            assert!(memlab_counter_new(c"\xff\xfe".as_ptr()).is_null());
            assert_eq!(memlab_counter_hit(ptr::null_mut(), 1), MEMLAB_ERR_NULL);
            assert_eq!(memlab_counter_for_each(ptr::null(), None, ptr::null_mut()), MEMLAB_ERR_NULL);
            memlab_counter_free(ptr::null_mut());
            memlab_string_free(ptr::null_mut());
        }
    }

    #[test]
    fn panicking_closure_is_contained() {
        let counter = Counter { label: "x".into(), hits: vec![1, 2, 3] };
        let mut calls = 0;
        for_each(&counter, |_| {
            calls += 1;
            panic!("inside callback");
        });
        assert_eq!(calls, 1, "iteration stopped at the first panic, process survived");
    }
}
