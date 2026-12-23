use std::fmt;
use std::sync::Arc;

use libbox_sys as sys;
use tokio::sync::{Mutex, oneshot};

use crate::address::{Address, RawAddress};
use crate::callback;
use crate::dialer::DialerInner;
use crate::error::{ErrorSlot, Result};

const MAX_DATAGRAM: usize = 65535;

type Datagram = (Vec<u8>, Address);
type Pending<T> = Mutex<Option<oneshot::Receiver<Result<T>>>>;

/// A UDP session through an outbound. Datagram boundaries and source
/// addresses are preserved.
///
/// Sends and receives are each serialized. Dropping a pending call leaves
/// the operation running; the next call of the same kind waits for it, so a
/// dropped receive loses at most that datagram.
pub struct UdpSession {
    raw: sys::wlbox_udp,
    _dialer: Arc<DialerInner>,
    send: Pending<usize>,
    recv: Pending<Datagram>,
}

impl UdpSession {
    pub(crate) fn new(raw: sys::wlbox_udp, dialer: Arc<DialerInner>) -> Self {
        Self {
            raw,
            _dialer: dialer,
            send: Mutex::new(None),
            recv: Mutex::new(None),
        }
    }

    /// Sends a datagram of 1 to 65535 bytes to the session's target.
    pub async fn send(&self, data: &[u8]) -> Result<usize> {
        self.send_inner(None, data).await
    }

    /// Sends a datagram of 1 to 65535 bytes to `target`.
    pub async fn send_to(&self, data: &[u8], target: &Address) -> Result<usize> {
        self.send_inner(Some(target), data).await
    }

    async fn send_inner(&self, target: Option<&Address>, data: &[u8]) -> Result<usize> {
        let target = target.map(RawAddress::new).transpose()?;
        let mut pending = self.send.lock().await;
        if let Some(abandoned) = pending.as_mut() {
            let _ = abandoned.await;
            *pending = None;
        }
        let receiver = pending.insert(self.submit_send(target.as_ref(), data)?);
        let result = receiver.await;
        *pending = None;
        result.map_err(|_| callback::lost())?
    }

    fn submit_send(&self, target: Option<&RawAddress>, data: &[u8]) -> Result<oneshot::Receiver<Result<usize>>> {
        let (user, receiver) = callback::reply::<usize>();
        let mut error = ErrorSlot::new();
        // SAFETY: `data` and `target` are valid for the call, which copies
        // them; `user` matches `on_write`.
        let status = unsafe {
            sys::wlbox_udp_send(
                self.raw,
                target.map_or(std::ptr::null(), RawAddress::as_ptr),
                data.as_ptr(),
                data.len(),
                Some(callback::on_write),
                user,
                error.as_mut_ptr(),
            )
        };
        if status != sys::WLBOX_OK {
            // SAFETY: the library rejected the operation and kept no pointer.
            unsafe { callback::discard::<usize>(user) };
            return Err(error.into_error(status));
        }
        Ok(receiver)
    }

    fn submit_recv(&self) -> Result<oneshot::Receiver<Result<Datagram>>> {
        let (user, receiver) = callback::reply::<Datagram>();
        let mut error = ErrorSlot::new();
        // SAFETY: the handle is open; `user` matches `on_recv`.
        let status = unsafe {
            sys::wlbox_udp_recv(
                self.raw,
                MAX_DATAGRAM,
                Some(callback::on_recv),
                user,
                error.as_mut_ptr(),
            )
        };
        if status != sys::WLBOX_OK {
            // SAFETY: the library rejected the operation and kept no pointer.
            unsafe { callback::discard::<Datagram>(user) };
            return Err(error.into_error(status));
        }
        Ok(receiver)
    }

    /// Receives one datagram into `buf` and returns its length and source.
    /// A datagram longer than `buf` is truncated.
    pub async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, Address)> {
        let mut pending = self.recv.lock().await;
        if pending.is_none() {
            *pending = Some(self.submit_recv()?);
        }
        let receiver = pending.as_mut().expect("receive submitted above");
        let result = receiver.await;
        *pending = None;
        let (data, source) = result.map_err(|_| callback::lost())??;
        let len = data.len().min(buf.len());
        buf[..len].copy_from_slice(&data[..len]);
        Ok((len, source))
    }
}

impl Drop for UdpSession {
    fn drop(&mut self) {
        // SAFETY: the handle is closed exactly once.
        unsafe { sys::wlbox_udp_close(self.raw) };
    }
}

impl fmt::Debug for UdpSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UdpSession")
            .field("id", &self.raw.id)
            .finish_non_exhaustive()
    }
}
