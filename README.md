# WayLine libbox

**English** | [简体中文](README.zh-CN.md)

Connect your application through [sing-box](https://github.com/SagerNet/sing-box) proxies without running a separate proxy process. This library has an async Rust API and a C ABI for every other language.

It was written for [WayLine](https://github.com/GalaxyBlender/wayline) and has no dependency on it, so you can use it in any project.

## Features

- **Choose a proxy per connection.** Open TCP connections, and UDP sessions where the protocol supports them, through the outbound you name. A failed proxy never falls back to a direct connection.
- **Import proxies offline.** Read share links, Clash/Mihomo YAML, sing-box JSON, and Base64 subscriptions.
- **Leave the system alone.** The library opens no listening port, creates no TUN device, and changes no system setting.
- **Many protocols.** SOCKS, HTTP, Shadowsocks, ShadowTLS, Snell, VMess, VLESS, Trojan, AnyTLS, Hysteria, Hysteria2, TUIC, SSH, and Tor.

Inbounds, TUN, and routing rules are not included.

## Requirements

- Go 1.26 or later and a C compiler, to build the native library
- Stable Rust, for the Rust API

Linux on x86-64 is tested. See [platform support](docs/platforms.md) for Windows, macOS, Android, and iOS.

## Use it from Rust

```toml
[dependencies]
libbox = { git = "https://github.com/GalaxyBlender/wayline-libbox", tag = "v0.1.0" }
serde_json = "1"
tokio = { version = "1", features = ["io-util", "macros", "rt-multi-thread"] }
```

`cargo build` compiles the native library with Go. The first build downloads the Go modules.

```rust,no_run
use libbox::{Address, Dialer, DialerConfig, parse_proxies};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Turn a share link into a sing-box outbound and give it a tag.
    let import = parse_proxies("trojan://password@proxy.example:443#Node")?;
    let mut outbound = import.proxies[0].outbound.clone();
    outbound.insert("tag".into(), "node".into());

    let config = serde_json::json!({ "outbounds": [outbound] }).to_string();
    let dialer = Dialer::open(&DialerConfig::from_json(config))?;

    // Pick the outbound for this connection by its tag.
    let target = Address::domain("example.com", 80);
    let mut stream = dialer.connect_tcp("node", &target, Some(Duration::from_secs(10))).await?;
    stream.write_all(b"HEAD / HTTP/1.0\r\nHost: example.com\r\n\r\n").await?;
    let mut response = String::new();
    stream.read_to_string(&mut response).await?;
    println!("{response}");
    Ok(())
}
```

`DialerConfig` takes any [sing-box outbound](https://sing-box.sagernet.org/configuration/outbound/), so you can also write the JSON yourself. To try a proxy you already have, run the [example](examples/http_head.rs):

```sh
cargo run --example http_head -- 'socks5h://127.0.0.1:1080' example.com
```

To link a library you built earlier, set `WLBOX_NATIVE_LIB_DIR` to its directory. Windows always needs this.

## Use it from C and other languages

Build the library and its header into `.local/native/<os>-<arch>/`:

```sh
tools/build-native.sh archive   # static library
tools/build-native.sh shared    # shared library
```

```c
#include <stdio.h>
#include <string.h>
#include "wlbox.h"

int main(void) {
  const char *link = "trojan://password@proxy.example:443#Node";
  char *json = NULL;
  wlbox_error err = {0};
  if (wlbox_import_parse(link, strlen(link), &json, &err) != WLBOX_OK) {
    fprintf(stderr, "%s\n", err.message);
    wlbox_error_clear(&err);
    return 1;
  }
  puts(json);
  wlbox_string_free(json);
  return 0;
}
```

```sh
lib=.local/native/linux-amd64
cc app.c -I"$lib" "$lib/libwlbox.a" -lpthread -ldl -lm -lresolv -o app
```

[`wlbox.h`](native/include/wlbox.h) documents every function and its ownership rules. For TCP and UDP connections with callbacks, see the [C contract test](tests/c/socks_echo.c).

## Documentation

- [C ABI](docs/abi.md): handles, callbacks, lifetimes, and the configuration format
- [Platform support](docs/platforms.md): what is tested on each target, system libraries, and known limitations
- [Development](docs/development.md): project layout, checks, and releases

## Contributing

Report bugs and suggest features in [Issues](https://github.com/GalaxyBlender/wayline-libbox/issues). Before you open a pull request, run the [checks](docs/development.md#checks).

## License

[GPL-3.0-or-later](LICENSE). The library links sing-box, which adds [a condition about its name](LICENSE.sing-box). Both apply to applications that you distribute with this library.

This project is not affiliated with or endorsed by the sing-box project.
