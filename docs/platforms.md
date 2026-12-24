# Platform support

The library is developed and tested on Linux x86-64. The other targets below pass some of the checks.

| Target | Header | Go code | Native library | Tests |
| --- | --- | --- | --- | --- |
| Linux x86-64 | Yes | Yes | Static and shared | Go, C, and Rust |
| Linux arm64 | Yes | Yes | Not tested | Not tested |
| Windows x86-64 | Yes | Yes | DLL, with MinGW | Importing, and TCP over VLESS, in WayLine's tests |
| Windows arm64 | Yes | Yes | Not tested | Not tested |
| macOS arm64, x86-64 | Yes | Yes | Static | Importing, and TCP over VLESS, in WayLine's tests |
| Android arm64, armv7, x86-64 | Yes | Yes | Not tested | Not tested |
| iOS device, simulator | Yes | Yes | Not tested | Not tested |

**Header** means that `wlbox.h` compiles as C11 and C++17 for the target. **Go code** means that the engine compiles for the target without cgo.

The build uses sing-box v1.14.10 with the build tags `with_quic,with_utls`.

## System libraries

The Rust crate links these for you. Add them yourself when you link `libwlbox.a` from another language.

| Target | Libraries |
| --- | --- |
| Linux | `pthread`, `dl`, `m`, `resolv` |
| Android | `log`, `dl`, `m` |
| macOS | `resolv`, and the frameworks `CoreFoundation`, `Foundation`, `IOKit`, `Network`, and `Security` |
| iOS | `resolv`, and the frameworks `CoreFoundation`, `Foundation`, `Network`, `Security`, and `UIKit` |

## Windows

Windows uses a DLL. Build it with MinGW, then point Cargo to it:

```sh
CC=x86_64-w64-mingw32-gcc tools/build-native.sh shared windows/amd64
export WLBOX_NATIVE_LIB_DIR="$PWD/.local/native/windows-amd64"
cargo build --target x86_64-pc-windows-gnu
```

The script also writes the import libraries `libwlbox.dll.a` for MinGW and `wlbox.lib` for MSVC. The DLL depends only on `KERNEL32` and the Universal C Runtime.

Release memory from the library with `wlbox_error_clear` and `wlbox_string_free`. Your program's own `free` may belong to another C runtime.

A dialer doesn't start under Wine 11.23. sing-box needs `InitializeIpInterfaceEntry` from `iphlpapi`, which Wine lacks, so `wlbox_dialer_open` fails with `WLBOX_ERR_INTERNAL`.

## Protocol coverage

The tests send TCP and UDP traffic through local servers for SOCKS, Shadowsocks, VMess, VLESS, Trojan, AnyTLS, Hysteria, Hysteria2, and TUIC. HTTP over TLS, Snell, SSH, ShadowTLS, Tor, and REALITY are available but not tested against a server.

## Known limitations

- **Ending a request early.** SOCKS, HTTP, and Trojan connections can close their sending side alone. Most encrypted or multiplexed protocols can't, and `wlbox_tcp_shutdown_write` returns `WLBOX_ERR_UNSUPPORTED`. Your application decides how long to keep reading.
- **Rejected connections.** When a proxy refuses a connection, the error is `WLBOX_ERR_NETWORK`. `WLBOX_ERR_REJECTED` is reserved for a future version.
- **Panics in sing-box.** A panic during a call into the library becomes `WLBOX_ERR_INTERNAL`. A panic in one of sing-box's background goroutines still ends the process.
- **Logs.** sing-box logs are turned off, and there is no way to read them yet.
- **Extra symbols.** The shared library also exports `wlboxgo_*` symbols. They are internal and can change at any time.
