use std::fmt;

use libbox_sys as sys;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::abi::{self, OwnedString};
use crate::error::{Error, ErrorKind, ErrorSlot, Result};

/// Proxies found in one share link or subscription body.
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct Import {
    pub proxies: Vec<ImportedProxy>,
    /// Entries left out, with the reason.
    pub skipped: Vec<Skipped>,
}

/// A validated proxy. Its `Debug` output omits the outbound, which holds
/// credentials; the other fields are safe to display.
#[derive(Clone, PartialEq, Deserialize)]
pub struct ImportedProxy {
    pub name: String,
    /// The sing-box outbound type, such as `vless`.
    #[serde(rename = "type")]
    pub kind: String,
    pub server: String,
    pub server_port: u16,
    /// Networks the outbound carries: `tcp`, `udp`.
    pub network: Vec<String>,
    /// False when the source asked for names to be resolved locally.
    pub remote_dns: bool,
    /// The sing-box outbound without a tag. Add a unique `tag` to use it in a
    /// [`DialerConfig`](crate::DialerConfig).
    pub outbound: Map<String, Value>,
}

impl ImportedProxy {
    pub fn supports_udp(&self) -> bool {
        self.network.iter().any(|network| network == "udp")
    }
}

impl fmt::Debug for ImportedProxy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ImportedProxy")
            .field("name", &self.name)
            .field("kind", &self.kind)
            .field("server", &self.server)
            .field("server_port", &self.server_port)
            .field("network", &self.network)
            .field("remote_dns", &self.remote_dns)
            .finish_non_exhaustive()
    }
}

/// An entry that was not imported.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Skipped {
    /// Display name from the source; may be empty.
    pub name: String,
    pub reason: SkipReason,
    /// What was wrong, in words that never quote parameter values.
    pub detail: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum SkipReason {
    /// The entry needs a protocol or option this build lacks.
    Unsupported,
    Malformed,
    /// An equal proxy came earlier in the same content.
    Duplicate,
}

/// Reads proxies from a share link, a list of links, Clash/Mihomo YAML,
/// sing-box JSON, or the Base64 form of any of them.
///
/// Works offline and treats `content` as untrusted: outbounds that would read
/// local files or depend on other outbounds are skipped. Fails with
/// [`ErrorKind::InvalidConfig`] when the format is not recognized.
pub fn parse_proxies(content: &str) -> Result<Import> {
    abi::ensure_compatible()?;
    let mut json = std::ptr::null_mut();
    let mut error = ErrorSlot::new();
    // SAFETY: the content buffer and out pointers are valid for the call.
    let status =
        unsafe { sys::wlbox_import_parse(content.as_ptr().cast(), content.len(), &mut json, error.as_mut_ptr()) };
    error.check(status)?;
    let owned = OwnedString(json);
    // The decoder's message could quote the outbound.
    serde_json::from_slice(owned.bytes()).map_err(|_| Error::new(ErrorKind::Internal, "decode imported proxies"))
}
