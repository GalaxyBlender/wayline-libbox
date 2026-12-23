//! Raw bindings to the C ABI declared in `native/include/wlbox.h`.
//!
//! Everything here is `unsafe` to call and follows the ownership rules written
//! in the header. Use the `libbox` crate for a safe interface.
//!
//! The build script links the native library. By default it builds it from
//! `native/` with Go; set `WLBOX_NATIVE_LIB_DIR` to a directory holding a
//! prebuilt `libwlbox.a` (or a shared library) to skip that.

#![no_std]
#![allow(
    non_camel_case_types,
    unreachable_pub,
    clippy::all,
    clippy::undocumented_unsafe_blocks
)]

include!("bindings.rs");
