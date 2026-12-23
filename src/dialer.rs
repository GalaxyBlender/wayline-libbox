use std::ffi::CString;
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use libbox_sys as sys;
use serde::Deserialize;
use tokio::sync::oneshot;

use crate::abi::{self, OwnedString};
use crate::address::{Address, RawAddress};
use crate::callback;
use crate::error::{Error, ErrorKind, ErrorSlot, Result};
use crate::tcp::TcpStream;
use crate::udp::UdpSession;

/// Trusted outbound configuration: JSON `{"outbounds": [...]}` holding
/// sing-box outbound objects with unique tags.
///
/// Its `Debug` output omits the content, which holds credentials.
#[derive(Clone)]
pub struct DialerConfig {
    json: String,
}

impl DialerConfig {
    pub fn from_json(json: impl Into<String>) -> Self {
        Self { json: json.into() }
    }

    pub fn as_json(&self) -> &str {
        &self.json
    }
}

impl fmt::Debug for DialerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DialerConfig").finish_non_exhaustive()
    }
}

/// One configured outbound.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct OutboundInfo {
    pub tag: String,
    /// The sing-box outbound type, such as `socks` or `vless`.
    #[serde(rename = "type")]
    pub kind: String,
    /// Networks the outbound carries: `tcp`, `udp`.
    pub network: Vec<String>,
    /// Tags of the outbounds this one dials through.
    pub dependencies: Vec<String>,
}

impl OutboundInfo {
    pub fn supports_tcp(&self) -> bool {
        self.network.iter().any(|network| network == "tcp")
    }

    pub fn supports_udp(&self) -> bool {
        self.network.iter().any(|network| network == "udp")
    }
}

/// An outbound-only sing-box instance that dials through a chosen outbound.
///
/// Clones share the instance. Connections keep it alive; dropping the last
/// handle and connection closes it. [`Dialer::close`] closes it explicitly.
/// Failures never fall back to a direct connection.
#[derive(Debug, Clone)]
pub struct Dialer {
    inner: Arc<DialerInner>,
}

#[derive(Debug)]
pub(crate) struct DialerInner {
    raw: sys::wlbox_dialer,
    closed: AtomicBool,
}

impl Drop for DialerInner {
    fn drop(&mut self) {
        if !self.closed.swap(true, Ordering::AcqRel) {
            // SAFETY: the handle is open; no callback is registered.
            unsafe { sys::wlbox_dialer_close(self.raw, 0, None, std::ptr::null_mut()) };
        }
    }
}

impl Dialer {
    /// Validates `config` and starts the instance. Opens no listener and
    /// changes no system setting.
    pub fn open(config: &DialerConfig) -> Result<Self> {
        abi::ensure_compatible()?;
        let mut raw = sys::wlbox_dialer::default();
        let mut error = ErrorSlot::new();
        // SAFETY: the config buffer and out pointers are valid for the call.
        let status = unsafe {
            sys::wlbox_dialer_open(
                config.json.as_ptr().cast(),
                config.json.len(),
                &mut raw,
                error.as_mut_ptr(),
            )
        };
        error.check(status)?;
        Ok(Self {
            inner: Arc::new(DialerInner {
                raw,
                closed: AtomicBool::new(false),
            }),
        })
    }

    /// Describes the configured outbounds in configuration order.
    pub fn outbounds(&self) -> Result<Vec<OutboundInfo>> {
        self.ensure_open()?;
        let mut json = std::ptr::null_mut();
        let mut error = ErrorSlot::new();
        // SAFETY: out pointers are valid for the call.
        let status = unsafe { sys::wlbox_dialer_outbounds_json(self.inner.raw, &mut json, error.as_mut_ptr()) };
        error.check(status)?;
        let owned = OwnedString(json);
        serde_json::from_slice(owned.bytes())
            .map_err(|err| Error::new(ErrorKind::Internal, format!("decode outbounds: {err}")))
    }

    /// Connects to `target` through the outbound `tag`. `timeout` of `None`
    /// waits until the outbound gives up. Dropping the future cancels it.
    pub async fn connect_tcp(&self, tag: &str, target: &Address, timeout: Option<Duration>) -> Result<TcpStream> {
        let (receiver, op) = self.submit_connect(tag, target, timeout, Network::Tcp)?;
        let guard = CancelOnDrop(op);
        let raw = receiver.await.map_err(|_| callback::lost())??;
        std::mem::forget(guard);
        Ok(TcpStream::new(sys::wlbox_tcp { id: raw }, self.inner.clone()))
    }

    /// Opens a UDP session through the outbound `tag`. `target` is the
    /// default destination of [`UdpSession::send`].
    pub async fn open_udp(&self, tag: &str, target: &Address, timeout: Option<Duration>) -> Result<UdpSession> {
        let (receiver, op) = self.submit_connect(tag, target, timeout, Network::Udp)?;
        let guard = CancelOnDrop(op);
        let raw = receiver.await.map_err(|_| callback::lost())??;
        std::mem::forget(guard);
        Ok(UdpSession::new(sys::wlbox_udp { id: raw }, self.inner.clone()))
    }

    /// Submits a connect; the receiver yields the new handle id.
    fn submit_connect(
        &self,
        tag: &str,
        target: &Address,
        timeout: Option<Duration>,
        network: Network,
    ) -> Result<(oneshot::Receiver<Result<u64>>, sys::wlbox_op)> {
        self.ensure_open()?;
        let tag = tag_string(tag)?;
        let target = RawAddress::new(target)?;
        let (user, receiver) = callback::reply::<u64>();
        let mut op = 0;
        let mut error = ErrorSlot::new();
        // SAFETY: arguments are valid for the call; `user` matches the
        // callback of the chosen network.
        let status = unsafe {
            match network {
                Network::Tcp => sys::wlbox_dialer_connect_tcp(
                    self.inner.raw,
                    tag.as_ptr(),
                    target.as_ptr(),
                    timeout_ms(timeout),
                    Some(callback::on_tcp),
                    user,
                    &mut op,
                    error.as_mut_ptr(),
                ),
                Network::Udp => sys::wlbox_dialer_open_udp(
                    self.inner.raw,
                    tag.as_ptr(),
                    target.as_ptr(),
                    timeout_ms(timeout),
                    Some(callback::on_udp),
                    user,
                    &mut op,
                    error.as_mut_ptr(),
                ),
            }
        };
        if status != sys::WLBOX_OK {
            // SAFETY: the library rejected the operation and kept no pointer.
            unsafe { callback::discard::<u64>(user) };
            return Err(error.into_error(status));
        }
        Ok((receiver, op))
    }

    /// Stops new operations and cancels pending connects. Open connections
    /// may finish for up to `drain`; then they are closed and fail with
    /// [`ErrorKind::Closed`]. Resolves once the instance stopped and no
    /// library callback for it can run anymore.
    pub async fn close(&self, drain: Duration) -> Result<()> {
        let receiver = self.submit_close(drain)?;
        receiver.await.map_err(|_| callback::lost())?
    }

    fn submit_close(&self, drain: Duration) -> Result<oneshot::Receiver<Result<()>>> {
        if self.inner.closed.swap(true, Ordering::AcqRel) {
            return Err(closed());
        }
        let (user, receiver) = callback::reply::<()>();
        // SAFETY: the handle is open; `user` matches `on_done`.
        let status = unsafe { sys::wlbox_dialer_close(self.inner.raw, drain_ms(drain), Some(callback::on_done), user) };
        if status != sys::WLBOX_OK {
            // SAFETY: the library rejected the operation and kept no pointer.
            unsafe { callback::discard::<()>(user) };
            // SAFETY: no message is available for this call.
            return Err(unsafe { Error::from_raw(status, std::ptr::null()) });
        }
        Ok(receiver)
    }

    fn ensure_open(&self) -> Result<()> {
        if self.inner.closed.load(Ordering::Acquire) {
            Err(closed())
        } else {
            Ok(())
        }
    }
}

#[derive(Clone, Copy)]
enum Network {
    Tcp,
    Udp,
}

/// Cancels a pending connect when its future is dropped.
struct CancelOnDrop(sys::wlbox_op);

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        // The callback still runs and closes the stream if one was opened.
        // SAFETY: cancelling an unknown or finished op is harmless.
        unsafe { sys::wlbox_op_cancel(self.0) };
    }
}

fn closed() -> Error {
    Error::new(ErrorKind::Closed, "dialer is closed")
}

fn tag_string(tag: &str) -> Result<CString> {
    CString::new(tag).map_err(|_| Error::new(ErrorKind::InvalidArgument, "tag contains NUL"))
}

/// Converts to the ABI's milliseconds, where 0 means no timeout.
fn timeout_ms(timeout: Option<Duration>) -> u32 {
    match timeout {
        None => 0,
        Some(timeout) => u32::try_from(timeout.as_millis()).unwrap_or(u32::MAX).max(1),
    }
}

fn drain_ms(drain: Duration) -> u32 {
    u32::try_from(drain.as_millis()).unwrap_or(u32::MAX)
}
