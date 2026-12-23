use std::ffi::{CStr, CString};
use std::fmt;
use std::net::{IpAddr, SocketAddr};

use libbox_sys as sys;

use crate::error::{Error, ErrorKind, Result};

/// A destination. IP addresses are used as given; domains are passed to the
/// outbound, which resolves them on the proxy side when the protocol can.
/// Resolve locally and pass [`Address::Ip`] to keep resolution on the host.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Address {
    Ip(SocketAddr),
    Domain(String, u16),
}

impl Address {
    pub fn domain(host: impl Into<String>, port: u16) -> Self {
        Self::Domain(host.into(), port)
    }

    pub fn port(&self) -> u16 {
        match self {
            Self::Ip(addr) => addr.port(),
            Self::Domain(_, port) => *port,
        }
    }

    /// Reads an address passed to a callback.
    ///
    /// # Safety
    /// `raw` is NULL or points to a valid `wlbox_address`.
    pub(crate) unsafe fn from_raw(raw: *const sys::wlbox_address) -> Option<Self> {
        // SAFETY: guaranteed by the caller.
        let raw = unsafe { raw.as_ref() }?;
        if raw.host.is_null() {
            return None;
        }
        // SAFETY: the library passes a NUL-terminated host.
        let host = unsafe { CStr::from_ptr(raw.host) }.to_str().ok()?;
        match raw.kind {
            sys::WLBOX_ADDRESS_IP => Some(Self::Ip(SocketAddr::new(host.parse::<IpAddr>().ok()?, raw.port))),
            sys::WLBOX_ADDRESS_DOMAIN => Some(Self::Domain(host.to_owned(), raw.port)),
            _ => None,
        }
    }
}

impl From<SocketAddr> for Address {
    fn from(addr: SocketAddr) -> Self {
        Self::Ip(addr)
    }
}

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ip(addr) => addr.fmt(f),
            Self::Domain(host, port) => write!(f, "{host}:{port}"),
        }
    }
}

/// An address in ABI form; borrowed by the library during one call.
pub(crate) struct RawAddress {
    // Keeps the buffer `raw.host` points into alive.
    _host: CString,
    raw: sys::wlbox_address,
}

// SAFETY: `raw.host` points into the owned `_host` buffer, which moves with
// the value and is never mutated.
unsafe impl Send for RawAddress {}
// SAFETY: as above; shared access only reads.
unsafe impl Sync for RawAddress {}

impl RawAddress {
    pub(crate) fn new(address: &Address) -> Result<Self> {
        let (kind, host, port) = match address {
            Address::Ip(addr) => (sys::WLBOX_ADDRESS_IP, addr.ip().to_string(), addr.port()),
            Address::Domain(host, port) => (sys::WLBOX_ADDRESS_DOMAIN, host.clone(), *port),
        };
        let host = CString::new(host).map_err(|_| Error::new(ErrorKind::InvalidArgument, "host contains NUL"))?;
        let raw = sys::wlbox_address {
            kind,
            port,
            host: host.as_ptr(),
        };
        Ok(Self { _host: host, raw })
    }

    pub(crate) fn as_ptr(&self) -> *const sys::wlbox_address {
        &self.raw
    }
}
