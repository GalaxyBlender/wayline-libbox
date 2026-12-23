# WayLine libbox

[English](README.md) | **简体中文**

让你的应用直接通过 [sing-box](https://github.com/SagerNet/sing-box) 代理联网，不用另外运行代理进程。提供异步 Rust 接口，其他语言可以使用 C ABI。

它最初为 [WayLine](https://github.com/GalaxyBlender/wayline) 编写，但不依赖 WayLine，可以用在任何项目里。

## 功能

- **每个连接单独选择代理。** 通过你指定的出站建立 TCP 连接；协议支持 UDP 时也可以建立 UDP 会话。代理失败时不会改为直连。
- **离线导入代理。** 支持分享链接、Clash/Mihomo YAML、sing-box JSON 和 Base64 订阅内容。
- **不改动系统。** 不监听端口，不创建 TUN 设备，也不修改系统设置。
- **支持多种协议。** SOCKS、HTTP、Shadowsocks、ShadowTLS、Snell、VMess、VLESS、Trojan、AnyTLS、Hysteria、Hysteria2、TUIC、SSH 和 Tor。

不包含入站、TUN 和路由规则。

## 环境要求

- Go 1.26 或更高版本和 C 编译器，用来构建原生库
- 稳定版 Rust，使用 Rust 接口时需要

目前在 Linux x86-64 上测试。Windows、macOS、Android 和 iOS 的情况见[平台支持](docs/platforms.md)（英文）。

## 在 Rust 中使用

```toml
[dependencies]
libbox = { git = "https://github.com/GalaxyBlender/wayline-libbox", tag = "v0.1.0" }
serde_json = "1"
tokio = { version = "1", features = ["io-util", "macros", "rt-multi-thread"] }
```

`cargo build` 会调用 Go 编译原生库，首次构建时会下载 Go 模块。

```rust,no_run
use libbox::{Address, Dialer, DialerConfig, parse_proxies};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // 把分享链接转换成 sing-box 出站，并设置标签。
    let import = parse_proxies("trojan://password@proxy.example:443#Node")?;
    let mut outbound = import.proxies[0].outbound.clone();
    outbound.insert("tag".into(), "node".into());

    let config = serde_json::json!({ "outbounds": [outbound] }).to_string();
    let dialer = Dialer::open(&DialerConfig::from_json(config))?;

    // 用标签为这个连接选择出站。
    let target = Address::domain("example.com", 80);
    let mut stream = dialer.connect_tcp("node", &target, Some(Duration::from_secs(10))).await?;
    stream.write_all(b"HEAD / HTTP/1.0\r\nHost: example.com\r\n\r\n").await?;
    let mut response = String::new();
    stream.read_to_string(&mut response).await?;
    println!("{response}");
    Ok(())
}
```

`DialerConfig` 接受任何 [sing-box 出站](https://sing-box.sagernet.org/zh/configuration/outbound/)，也可以自己编写 JSON。如果手头有可用的代理，可以运行[示例](examples/http_head.rs)：

```sh
cargo run --example http_head -- 'socks5h://127.0.0.1:1080' example.com
```

要链接事先构建好的库，把 `WLBOX_NATIVE_LIB_DIR` 设为它所在的目录。在 Windows 上必须这样做。

## 在 C 和其他语言中使用

把库和头文件构建到 `.local/native/<os>-<arch>/`：

```sh
tools/build-native.sh archive   # 静态库
tools/build-native.sh shared    # 动态库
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

每个函数的用法和内存归属规则写在 [`wlbox.h`](native/include/wlbox.h) 里。用回调建立 TCP 和 UDP 连接的写法，参见 [C 契约测试](tests/c/socks_echo.c)。

## 文档

以下文档为英文。

- [C ABI](docs/abi.md)：句柄、回调、生命周期和配置格式
- [平台支持](docs/platforms.md)：各平台的测试情况、需要链接的系统库和已知限制
- [开发](docs/development.md)：项目结构、检查和发布

## 参与贡献

在 [Issues](https://github.com/GalaxyBlender/wayline-libbox/issues) 中报告问题或提出建议。提交 Pull Request 前，请先运行[检查](docs/development.md#checks)。

## 许可证

[GPL-3.0-or-later](LICENSE)。本库链接了 sing-box，后者对名称的使用[另有条件](LICENSE.sing-box)。如果你分发的应用包含本库，两者同样适用。

本项目与 sing-box 项目没有隶属关系，也未获其认可。
