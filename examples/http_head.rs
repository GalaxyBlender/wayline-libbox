//! Sends an HTTP request through the first proxy of a share link.
//!
//! ```sh
//! cargo run --example http_head -- 'socks5h://user:password@127.0.0.1:1080' example.com
//! ```

use std::env;
use std::error::Error;
use std::time::Duration;

use libbox::{Address, Dialer, DialerConfig, parse_proxies};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const TIMEOUT: Duration = Duration::from_secs(10);

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let mut args = env::args().skip(1);
    let (Some(link), Some(host)) = (args.next(), args.next()) else {
        return Err("usage: http_head <share-link> <host> [port]".into());
    };
    let port = args.next().map_or(Ok(80), |port| port.parse())?;

    let import = parse_proxies(&link)?;
    let Some(proxy) = import.proxies.first() else {
        return Err(format!("no usable proxy: {:?}", import.skipped).into());
    };
    // A dialer selects outbounds by tag. Imported ones have none yet.
    let mut outbound = proxy.outbound.clone();
    outbound.insert("tag".into(), "proxy".into());
    let config = serde_json::json!({ "outbounds": [outbound] }).to_string();

    let dialer = Dialer::open(&DialerConfig::from_json(config))?;
    let mut stream = dialer
        .connect_tcp("proxy", &Address::domain(host.as_str(), port), Some(TIMEOUT))
        .await?;
    let request = format!("HEAD / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).await?;
    let mut response = String::new();
    stream.read_to_string(&mut response).await?;
    print!("{response}");

    drop(stream);
    dialer.close(Duration::ZERO).await?;
    Ok(())
}
