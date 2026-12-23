//! Completion callbacks of asynchronous ABI calls.
//!
//! Each accepted operation gets a boxed oneshot sender as its `user` pointer.
//! The library invokes the callback exactly once, which reclaims the box. When
//! the library rejects an operation it never calls back, and the caller
//! reclaims the box with [`discard`].

use std::ffi::{c_char, c_void};

use libbox_sys as sys;
use tokio::sync::oneshot;

use crate::address::Address;
use crate::error::{Error, ErrorKind, Result};

type Reply<T> = oneshot::Sender<Result<T>>;

pub(crate) fn reply<T>() -> (*mut c_void, oneshot::Receiver<Result<T>>) {
    let (sender, receiver) = oneshot::channel();
    (Box::into_raw(Box::new(sender)).cast(), receiver)
}

/// Reclaims the user pointer of an operation the library rejected.
///
/// # Safety
/// `user` came from [`reply::<T>`] and the library never received ownership.
pub(crate) unsafe fn discard<T>(user: *mut c_void) {
    // SAFETY: guaranteed by the caller.
    drop(unsafe { Box::from_raw(user.cast::<Reply<T>>()) });
}

/// # Safety
/// `user` came from [`reply::<T>`] and is taken exactly once.
unsafe fn take<T>(user: *mut c_void) -> Reply<T> {
    // SAFETY: guaranteed by the caller.
    *unsafe { Box::from_raw(user.cast::<Reply<T>>()) }
}

/// # Safety
/// `message` is NULL or a valid NUL-terminated string.
unsafe fn outcome(status: sys::wlbox_status, message: *const c_char) -> Result<()> {
    if status == sys::WLBOX_OK {
        Ok(())
    } else {
        // SAFETY: guaranteed by the caller.
        Err(unsafe { Error::from_raw(status, message) })
    }
}

/// The operation was dropped by the library without a completion.
pub(crate) fn lost() -> Error {
    Error::new(ErrorKind::Internal, "operation completion was lost")
}

pub(crate) unsafe extern "C" fn on_done(user: *mut c_void, status: sys::wlbox_status, message: *const c_char) {
    // SAFETY: the library passes back the pointer from `reply::<()>` once.
    let reply = unsafe { take::<()>(user) };
    // SAFETY: the library passes a valid or NULL message.
    let _ = reply.send(unsafe { outcome(status, message) });
}

pub(crate) unsafe extern "C" fn on_tcp(
    user: *mut c_void,
    status: sys::wlbox_status,
    message: *const c_char,
    stream: sys::wlbox_tcp,
) {
    // SAFETY: the library passes back the pointer from `reply::<u64>` once.
    let reply = unsafe { take::<u64>(user) };
    // SAFETY: the library passes a valid or NULL message.
    let result = unsafe { outcome(status, message) }.map(|()| stream.id);
    if let Err(Ok(_)) = reply.send(result) {
        // The connect future was dropped; nobody owns the stream.
        // SAFETY: the handle came from a successful connect.
        unsafe { sys::wlbox_tcp_close(stream) };
    }
}

pub(crate) unsafe extern "C" fn on_udp(
    user: *mut c_void,
    status: sys::wlbox_status,
    message: *const c_char,
    session: sys::wlbox_udp,
) {
    // SAFETY: the library passes back the pointer from `reply::<u64>` once.
    let reply = unsafe { take::<u64>(user) };
    // SAFETY: the library passes a valid or NULL message.
    let result = unsafe { outcome(status, message) }.map(|()| session.id);
    if let Err(Ok(_)) = reply.send(result) {
        // SAFETY: the handle came from a successful open.
        unsafe { sys::wlbox_udp_close(session) };
    }
}

pub(crate) unsafe extern "C" fn on_read(
    user: *mut c_void,
    status: sys::wlbox_status,
    message: *const c_char,
    data: *const u8,
    len: usize,
) {
    // SAFETY: the library passes back the pointer from `reply::<Vec<u8>>` once.
    let reply = unsafe { take::<Vec<u8>>(user) };
    // SAFETY: the library passes a valid or NULL message, and `len` readable
    // bytes at `data` when len > 0.
    let result = unsafe { outcome(status, message) }.map(|()| unsafe { copy(data, len) });
    let _ = reply.send(result);
}

pub(crate) unsafe extern "C" fn on_write(
    user: *mut c_void,
    status: sys::wlbox_status,
    message: *const c_char,
    written: usize,
) {
    // SAFETY: the library passes back the pointer from `reply::<usize>` once.
    let reply = unsafe { take::<usize>(user) };
    // SAFETY: the library passes a valid or NULL message.
    let _ = reply.send(unsafe { outcome(status, message) }.map(|()| written));
}

pub(crate) unsafe extern "C" fn on_recv(
    user: *mut c_void,
    status: sys::wlbox_status,
    message: *const c_char,
    data: *const u8,
    len: usize,
    source: *const sys::wlbox_address,
) {
    // SAFETY: the library passes back the pointer from `reply::<(Vec<u8>, Address)>` once.
    let reply = unsafe { take::<(Vec<u8>, Address)>(user) };
    // SAFETY: the library passes a valid or NULL message.
    let result = unsafe { outcome(status, message) }.and_then(|()| {
        // SAFETY: on success the library passes a valid source address and
        // `len` readable bytes at `data`.
        let source = unsafe { Address::from_raw(source) }
            .ok_or_else(|| Error::new(ErrorKind::Internal, "datagram without a valid source address"))?;
        // SAFETY: as above.
        Ok((unsafe { copy(data, len) }, source))
    });
    let _ = reply.send(result);
}

/// # Safety
/// `data` points to `len` readable bytes when `len > 0`.
unsafe fn copy(data: *const u8, len: usize) -> Vec<u8> {
    if len == 0 {
        return Vec::new();
    }
    // SAFETY: guaranteed by the caller.
    unsafe { std::slice::from_raw_parts(data, len) }.to_vec()
}
