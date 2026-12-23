//! Contract tests through real loopback proxies run by `wlbox-testpeer`.

use std::io::{BufRead, BufReader};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::OnceLock;
use std::time::Duration;

use libbox::{Address, Dialer, DialerConfig, ErrorKind, SkipReason, parse_proxies};
use serde::Deserialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[derive(Debug, Deserialize)]
struct PeerInfo {
    socks: SocketAddr,
    tcp_echo: SocketAddr,
    udp_echo: SocketAddr,
    username: String,
    password: String,
    links: Vec<String>,
}

struct Peer {
    child: Child,
    info: PeerInfo,
}

impl Drop for Peer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn peer_binary() -> &'static PathBuf {
    static BINARY: OnceLock<PathBuf> = OnceLock::new();
    BINARY.get_or_init(|| {
        let binary = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("wlbox-testpeer");
        let native = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("native");
        let status = Command::new("go")
            .current_dir(native)
            .args(["build", "-o"])
            .arg(&binary)
            .arg("./tests/testpeer/cmd")
            .status()
            .expect("run go build");
        assert!(status.success(), "build wlbox-testpeer");
        binary
    })
}

fn start_peer() -> Peer {
    let mut child = Command::new(peer_binary())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("start wlbox-testpeer");
    let mut line = String::new();
    BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut line)
        .expect("read peer description");
    let info = serde_json::from_str(&line).expect("parse peer description");
    Peer { child, info }
}

fn socks_config(peer: &PeerInfo, password: &str) -> DialerConfig {
    DialerConfig::from_json(
        serde_json::json!({
            "outbounds": [{
                "type": "socks",
                "tag": "proxy",
                "server": peer.socks.ip().to_string(),
                "server_port": peer.socks.port(),
                "username": peer.username,
                "password": password,
            }]
        })
        .to_string(),
    )
}

const TIMEOUT: Option<Duration> = Some(Duration::from_secs(5));

#[test]
fn build_info_describes_the_dialer_build() {
    let info = libbox::build_info().unwrap();
    assert_eq!(info.library_version, env!("CARGO_PKG_VERSION"));
    assert_eq!(info.abi_version, 1);
    assert_eq!(info.sing_box_version, "v1.14.10");
    assert!(info.features.contains(&"dialer".to_owned()));
    for kind in [
        "socks",
        "http",
        "shadowsocks",
        "vmess",
        "vless",
        "trojan",
        "hysteria2",
        "tuic",
    ] {
        assert!(info.outbound_types.contains(&kind.to_owned()), "missing {kind}");
    }
    assert!(!info.outbound_types.contains(&"direct".to_owned()));
}

#[tokio::test(flavor = "multi_thread")]
async fn tcp_round_trip_with_half_close() {
    let peer = start_peer();
    let dialer = Dialer::open(&socks_config(&peer.info, &peer.info.password)).unwrap();
    let outbounds = dialer.outbounds().unwrap();
    assert_eq!(outbounds.len(), 1);
    assert!(outbounds[0].supports_tcp() && outbounds[0].supports_udp());

    let mut stream = dialer
        .connect_tcp("proxy", &peer.info.tcp_echo.into(), TIMEOUT)
        .await
        .unwrap();
    let payload: Vec<u8> = (0..1_000_000u32).map(|i| (i % 251) as u8).collect();
    let (mut reader, mut writer) = tokio::io::split(stream);
    let expected = payload.clone();
    let writing = tokio::spawn(async move {
        writer.write_all(&payload).await.unwrap();
        writer.shutdown().await.unwrap();
        writer
    });
    let mut echoed = Vec::new();
    reader.read_to_end(&mut echoed).await.unwrap();
    assert!(echoed == expected, "echo differs");
    stream = reader.unsplit(writing.await.unwrap());
    assert_eq!(stream.read(&mut [0; 8]).await.unwrap(), 0);
    dialer.close(Duration::ZERO).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn domain_targets_are_sent_to_the_proxy() {
    let peer = start_peer();
    let dialer = Dialer::open(&socks_config(&peer.info, &peer.info.password)).unwrap();
    let target = Address::domain("localhost", peer.info.tcp_echo.port());
    let mut stream = dialer.connect_tcp("proxy", &target, TIMEOUT).await.unwrap();
    stream.write_all(b"by name").await.unwrap();
    let mut buf = [0; 7];
    stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"by name");
}

#[tokio::test(flavor = "multi_thread")]
async fn udp_round_trip_preserves_boundaries_and_source() {
    let peer = start_peer();
    let dialer = Dialer::open(&socks_config(&peer.info, &peer.info.password)).unwrap();
    let target = Address::from(peer.info.udp_echo);
    let session = dialer.open_udp("proxy", &target, TIMEOUT).await.unwrap();
    session.send(b"first").await.unwrap();
    session.send_to(b"second datagram", &target).await.unwrap();
    let mut buf = [0; 2048];
    let mut received = Vec::new();
    for _ in 0..2 {
        let (len, source) = tokio::time::timeout(Duration::from_secs(5), session.recv_from(&mut buf))
            .await
            .expect("datagram")
            .unwrap();
        assert_eq!(source, target);
        received.push(buf[..len].to_vec());
    }
    received.sort();
    assert_eq!(received, [b"first".to_vec(), b"second datagram".to_vec()]);
}

#[tokio::test(flavor = "multi_thread")]
async fn never_falls_back_to_direct() {
    let peer = start_peer();
    let dialer = Dialer::open(&socks_config(&peer.info, &peer.info.password)).unwrap();
    let err = dialer
        .connect_tcp("direct", &peer.info.tcp_echo.into(), TIMEOUT)
        .await
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::NotFound);

    for config in [
        r#"{"outbounds":[{"type":"direct","tag":"direct"}]}"#,
        r#"{"outbounds":[{"type":"selector","tag":"group","outbounds":["direct"]}]}"#,
        r#"{"outbounds":[],"inbounds":[]}"#,
    ] {
        let err = Dialer::open(&DialerConfig::from_json(config)).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidConfig, "{config}: {err}");
    }

    let wrong = Dialer::open(&socks_config(&peer.info, "wrong-password")).unwrap();
    let result = async {
        let mut stream = wrong.connect_tcp("proxy", &peer.info.tcp_echo.into(), TIMEOUT).await?;
        stream.write_all(b"x").await?;
        stream.flush().await?;
        let mut buf = [0; 1];
        let read = stream.read(&mut buf).await?;
        Ok::<_, Box<dyn std::error::Error>>(read)
    }
    .await;
    assert!(!matches!(result, Ok(1)), "authentication failure reached the target");
}

#[tokio::test(flavor = "multi_thread")]
async fn config_debug_hides_credentials() {
    let peer = start_peer();
    let config = socks_config(&peer.info, &peer.info.password);
    assert!(!format!("{config:?}").contains(&peer.info.password));
    let dialer = Dialer::open(&config).unwrap();
    assert!(!format!("{:?}", dialer.outbounds().unwrap()).contains(&peer.info.password));
}

#[tokio::test(flavor = "multi_thread")]
async fn dropped_connect_is_cancelled() {
    // Accepts TCP but never answers the SOCKS handshake.
    let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let config = DialerConfig::from_json(format!(
        r#"{{"outbounds":[{{"type":"socks","tag":"proxy","server":"127.0.0.1","server_port":{}}}]}}"#,
        silent.local_addr().unwrap().port()
    ));
    let dialer = Dialer::open(&config).unwrap();
    let target = Address::from(SocketAddr::from(([127, 0, 0, 1], 9)));
    let attempt = tokio::time::timeout(Duration::from_millis(100), dialer.connect_tcp("proxy", &target, None)).await;
    assert!(attempt.is_err(), "connect should still be pending");
    // Close completes only after the cancelled connect's callback returned.
    tokio::time::timeout(Duration::from_secs(5), dialer.close(Duration::ZERO))
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn close_drains_then_closes_connections() {
    let peer = start_peer();
    let dialer = Dialer::open(&socks_config(&peer.info, &peer.info.password)).unwrap();
    let other = Dialer::open(&socks_config(&peer.info, &peer.info.password)).unwrap();
    let mut stream = dialer
        .connect_tcp("proxy", &peer.info.tcp_echo.into(), TIMEOUT)
        .await
        .unwrap();
    let mut survivor = other
        .connect_tcp("proxy", &peer.info.tcp_echo.into(), TIMEOUT)
        .await
        .unwrap();

    // A read dropped before data arrives keeps its data for the next read.
    let early = tokio::time::timeout(Duration::from_millis(50), stream.read(&mut [0; 4])).await;
    assert!(early.is_err());
    stream.write_all(b"kept").await.unwrap();
    let mut buf = [0; 4];
    stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"kept");

    let closing = {
        let dialer = dialer.clone();
        tokio::spawn(async move { dialer.close(Duration::from_millis(200)).await })
    };
    // Still usable while draining.
    stream.write_all(b"draining").await.unwrap();
    let mut buf = [0; 8];
    stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"draining");
    let err = dialer
        .connect_tcp("proxy", &peer.info.tcp_echo.into(), TIMEOUT)
        .await
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Closed);

    closing.await.unwrap().unwrap();
    let err = stream.read(&mut buf).await.unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::NotConnected, "{err}");

    // Instances are isolated.
    survivor.write_all(b"alive").await.unwrap();
    let mut buf = [0; 5];
    survivor.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"alive");
}

#[tokio::test(flavor = "multi_thread")]
async fn concurrent_streams_keep_their_data() {
    let peer = start_peer();
    let dialer = Dialer::open(&socks_config(&peer.info, &peer.info.password)).unwrap();
    let mut tasks = Vec::new();
    for id in 0..32u8 {
        let dialer = dialer.clone();
        let target = Address::from(peer.info.tcp_echo);
        tasks.push(tokio::spawn(async move {
            let stream = dialer.connect_tcp("proxy", &target, TIMEOUT).await.unwrap();
            let payload = vec![id; 200_000];
            let (mut reader, mut writer) = tokio::io::split(stream);
            let expected = payload.clone();
            let writing = tokio::spawn(async move {
                writer.write_all(&payload).await.unwrap();
                writer.shutdown().await.unwrap();
            });
            let mut echoed = Vec::new();
            reader.read_to_end(&mut echoed).await.unwrap();
            writing.await.unwrap();
            assert!(echoed == expected, "stream {id} mixed data");
        }));
    }
    for task in tasks {
        task.await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn imported_links_dial_their_servers() {
    let peer = start_peer();
    let mut content = peer.info.links.join("\n");
    content.push_str("\nssr://unsupported#old");
    let import = parse_proxies(&content).unwrap();
    assert_eq!(import.proxies.len(), peer.info.links.len(), "{:?}", import.skipped);
    assert_eq!(import.skipped.len(), 1);
    assert_eq!(import.skipped[0].reason, SkipReason::Unsupported);
    assert!(!format!("{import:?}").contains(&peer.info.password));

    let outbounds: Vec<_> = import
        .proxies
        .iter()
        .map(|proxy| {
            let mut outbound = proxy.outbound.clone();
            outbound.insert("tag".into(), proxy.name.clone().into());
            outbound
        })
        .collect();
    let config = DialerConfig::from_json(serde_json::json!({ "outbounds": outbounds }).to_string());
    let dialer = Dialer::open(&config).unwrap();
    for proxy in &import.proxies {
        assert!(proxy.supports_udp(), "{proxy:?}");
        let mut stream = dialer
            .connect_tcp(&proxy.name, &peer.info.tcp_echo.into(), TIMEOUT)
            .await
            .unwrap();
        let payload = vec![7; 200_000];
        let expected = payload.clone();
        let mut echoed = vec![0; payload.len()];
        let exchange = async {
            let (mut reader, mut writer) = tokio::io::split(&mut stream);
            tokio::try_join!(writer.write_all(&payload), reader.read_exact(&mut echoed))
        };
        tokio::time::timeout(Duration::from_secs(10), exchange)
            .await
            .unwrap_or_else(|_| panic!("{} timed out", proxy.name))
            .unwrap();
        assert!(echoed == expected, "{} corrupted data", proxy.name);
    }
}

#[test]
fn unrecognized_content_is_an_error() {
    for content in ["", "<html></html>", "{}"] {
        assert!(parse_proxies(content).is_err(), "{content:?}");
    }
    let import = parse_proxies("vless://id@host:1?type=xhttp#x").unwrap();
    assert!(import.proxies.is_empty());
    assert_eq!(import.skipped[0].detail, "XHTTP transport");
}
