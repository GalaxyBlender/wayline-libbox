//! Checks and types shared by every call into the native library.

use std::ffi::{CStr, c_char};
use std::mem::size_of;
use std::sync::OnceLock;

use libbox_sys as sys;
use serde::Deserialize;

use crate::error::{Error, ErrorKind, Result};

/// What the linked native library contains.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[non_exhaustive]
pub struct BuildInfo {
    pub library_version: String,
    pub abi_version: u32,
    pub sing_box_version: String,
    pub go_version: String,
    /// Library features in this build, such as `dialer`.
    pub features: Vec<String>,
    /// sing-box outbound types a dialer accepts.
    pub outbound_types: Vec<String>,
}

/// Reads the build information of the linked native library.
pub fn build_info() -> Result<BuildInfo> {
    ensure_compatible()?;
    // SAFETY: the call has no preconditions; the result is released by OwnedString.
    let json = OwnedString(unsafe { sys::wlbox_build_info_json() });
    serde_json::from_slice(json.bytes())
        .map_err(|err| Error::new(ErrorKind::Internal, format!("decode build info: {err}")))
}

/// Verifies once that the linked library speaks the ABI these bindings were
/// generated for, with the same struct layout.
pub(crate) fn ensure_compatible() -> Result<()> {
    static CHECK: OnceLock<Result<()>> = OnceLock::new();
    CHECK.get_or_init(check).clone()
}

fn check() -> Result<()> {
    // SAFETY: the call has no preconditions.
    let version = unsafe { sys::wlbox_abi_version() };
    if version != sys::WLBOX_ABI_VERSION {
        return Err(Error::new(
            ErrorKind::Internal,
            format!(
                "native ABI {version} does not match bindings ABI {}",
                sys::WLBOX_ABI_VERSION
            ),
        ));
    }
    let layouts = [
        (sys::WLBOX_STRUCT_ERROR, "wlbox_error", size_of::<sys::wlbox_error>()),
        (
            sys::WLBOX_STRUCT_ADDRESS,
            "wlbox_address",
            size_of::<sys::wlbox_address>(),
        ),
        (sys::WLBOX_STRUCT_HANDLE, "handle", size_of::<sys::wlbox_dialer>()),
    ];
    for (id, name, expected) in layouts {
        // SAFETY: the call has no preconditions.
        let actual = unsafe { sys::wlbox_struct_size(id) };
        if actual != expected {
            return Err(Error::new(
                ErrorKind::Internal,
                format!("{name} is {actual} bytes in the native library, {expected} in the bindings"),
            ));
        }
    }
    Ok(())
}

/// A string returned by the library, released on drop.
pub(crate) struct OwnedString(pub(crate) *mut c_char);

impl OwnedString {
    pub(crate) fn bytes(&self) -> &[u8] {
        if self.0.is_null() {
            return &[];
        }
        // SAFETY: the library returns a NUL-terminated string it owns until freed.
        unsafe { CStr::from_ptr(self.0) }.to_bytes()
    }
}

impl Drop for OwnedString {
    fn drop(&mut self) {
        // SAFETY: the pointer came from the library and is freed once.
        unsafe { sys::wlbox_string_free(self.0) };
    }
}
