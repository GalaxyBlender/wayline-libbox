//! Connects through sing-box proxies chosen per connection.
//!
//! A [`Dialer`] runs an outbound-only sing-box instance and connects through
//! an outbound chosen per call, over TCP ([`TcpStream`]) or UDP
//! ([`UdpSession`]). It opens no listener, creates no TUN device and changes
//! no system setting. Callbacks of the native library complete futures; any
//! async runtime can poll them, and the I/O types implement Tokio's traits.
//!
//! [`parse_proxies`] turns share links and subscription bodies into outbounds
//! for a [`DialerConfig`] without network access.

mod abi;
mod address;
mod callback;
mod dialer;
mod error;
mod import;
mod tcp;
mod udp;

pub use abi::{BuildInfo, build_info};
pub use address::Address;
pub use dialer::{Dialer, DialerConfig, OutboundInfo};
pub use error::{Error, ErrorKind, Result};
pub use import::{Import, ImportedProxy, SkipReason, Skipped, parse_proxies};
pub use tcp::TcpStream;
pub use udp::UdpSession;

/// Compiles the examples in the READMEs.
#[cfg(doctest)]
mod readme {
    #[doc = include_str!("../README.md")]
    struct English;
    #[doc = include_str!("../README.zh-CN.md")]
    struct SimplifiedChinese;
}
