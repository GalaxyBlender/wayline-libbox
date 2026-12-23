use std::ffi::{CStr, c_char};
use std::fmt;
use std::io;

use libbox_sys as sys;

/// Failure class reported by the native library.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ErrorKind {
    InvalidArgument,
    InvalidConfig,
    /// The capability is missing from this build or the outbound.
    Unsupported,
    PermissionDenied,
    Timeout,
    Cancelled,
    /// The upstream refused the request.
    Rejected,
    /// Transport or protocol failure.
    Network,
    /// The object is closed or closing.
    Closed,
    /// An operation of this kind is already pending.
    Busy,
    InvalidHandle,
    /// The change needs a new instance.
    RestartRequired,
    /// Unknown outbound tag.
    NotFound,
    Internal,
    /// A status this version of the bindings does not know.
    Unknown(i32),
}

impl ErrorKind {
    pub(crate) fn from_status(status: sys::wlbox_status) -> Self {
        match status {
            sys::WLBOX_ERR_INVALID_ARGUMENT => Self::InvalidArgument,
            sys::WLBOX_ERR_INVALID_CONFIG => Self::InvalidConfig,
            sys::WLBOX_ERR_UNSUPPORTED => Self::Unsupported,
            sys::WLBOX_ERR_PERMISSION_DENIED => Self::PermissionDenied,
            sys::WLBOX_ERR_TIMEOUT => Self::Timeout,
            sys::WLBOX_ERR_CANCELLED => Self::Cancelled,
            sys::WLBOX_ERR_REJECTED => Self::Rejected,
            sys::WLBOX_ERR_NETWORK => Self::Network,
            sys::WLBOX_ERR_CLOSED => Self::Closed,
            sys::WLBOX_ERR_BUSY => Self::Busy,
            sys::WLBOX_ERR_INVALID_HANDLE => Self::InvalidHandle,
            sys::WLBOX_ERR_RESTART_REQUIRED => Self::RestartRequired,
            sys::WLBOX_ERR_NOT_FOUND => Self::NotFound,
            sys::WLBOX_ERR_INTERNAL => Self::Internal,
            other => Self::Unknown(other),
        }
    }

    fn io_kind(self) -> io::ErrorKind {
        match self {
            Self::InvalidArgument | Self::InvalidConfig => io::ErrorKind::InvalidInput,
            Self::Unsupported => io::ErrorKind::Unsupported,
            Self::PermissionDenied => io::ErrorKind::PermissionDenied,
            Self::Timeout => io::ErrorKind::TimedOut,
            Self::Cancelled => io::ErrorKind::Interrupted,
            Self::Rejected => io::ErrorKind::ConnectionRefused,
            Self::Closed => io::ErrorKind::NotConnected,
            Self::Busy => io::ErrorKind::ResourceBusy,
            Self::NotFound => io::ErrorKind::NotFound,
            Self::Network | Self::InvalidHandle | Self::RestartRequired | Self::Internal | Self::Unknown(_) => {
                io::ErrorKind::Other
            }
        }
    }
}

impl fmt::Display for ErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::InvalidArgument => "invalid argument",
            Self::InvalidConfig => "invalid config",
            Self::Unsupported => "unsupported",
            Self::PermissionDenied => "permission denied",
            Self::Timeout => "timeout",
            Self::Cancelled => "cancelled",
            Self::Rejected => "rejected",
            Self::Network => "network",
            Self::Closed => "closed",
            Self::Busy => "busy",
            Self::InvalidHandle => "invalid handle",
            Self::RestartRequired => "restart required",
            Self::NotFound => "not found",
            Self::Internal => "internal",
            Self::Unknown(status) => return write!(f, "status {status}"),
        };
        f.write_str(name)
    }
}

/// An error from the native library. Messages never contain configured
/// credentials.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{kind}: {message}")]
pub struct Error {
    kind: ErrorKind,
    message: String,
}

impl Error {
    pub(crate) fn new(kind: ErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }

    /// Builds an error from a status and an optional library message.
    ///
    /// # Safety
    /// `message` is NULL or a valid NUL-terminated string.
    pub(crate) unsafe fn from_raw(status: sys::wlbox_status, message: *const c_char) -> Self {
        let message = if message.is_null() {
            String::new()
        } else {
            // SAFETY: guaranteed by the caller.
            unsafe { CStr::from_ptr(message) }.to_string_lossy().into_owned()
        };
        Self::new(ErrorKind::from_status(status), message)
    }

    pub fn kind(&self) -> ErrorKind {
        self.kind
    }

    pub fn message(&self) -> &str {
        &self.message
    }
}

impl From<Error> for io::Error {
    fn from(error: Error) -> Self {
        io::Error::new(error.kind.io_kind(), error)
    }
}

pub type Result<T, E = Error> = std::result::Result<T, E>;

/// Receives the `wlbox_error` of a synchronous call.
pub(crate) struct ErrorSlot(sys::wlbox_error);

impl ErrorSlot {
    pub(crate) fn new() -> Self {
        Self(sys::wlbox_error::default())
    }

    pub(crate) fn as_mut_ptr(&mut self) -> *mut sys::wlbox_error {
        &mut self.0
    }

    /// Turns the status of the call that filled this slot into a result.
    pub(crate) fn check(self, status: sys::wlbox_status) -> Result<()> {
        if status == sys::WLBOX_OK {
            Ok(())
        } else {
            Err(self.into_error(status))
        }
    }

    /// The error of a call that failed with `status`.
    pub(crate) fn into_error(self, status: sys::wlbox_status) -> Error {
        // SAFETY: the library fills message with NULL or a valid string.
        unsafe { Error::from_raw(status, self.0.message) }
    }
}

impl Drop for ErrorSlot {
    fn drop(&mut self) {
        // SAFETY: the slot is zeroed or filled by the library.
        unsafe { sys::wlbox_error_clear(&mut self.0) };
    }
}
