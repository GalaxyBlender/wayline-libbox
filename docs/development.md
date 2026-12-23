# Development

## Project layout

```text
libbox (src/)  →  libbox-sys  →  C ABI (native/include/wlbox.h)  →  Go (native/)  →  sing-box
```

| Path | Contents |
| --- | --- |
| `src/` | The `libbox` crate, a safe async interface |
| `libbox-sys/` | Generated bindings, and the build script that builds or links the native library |
| `native/include/wlbox.h` | The C ABI |
| `native/cabi/` | The C entry points and Go exports |
| `native/internal/engine/` | The dialer: connections, cancellation, and closing |
| `native/internal/importer/` | Share links, Clash YAML, and sing-box JSON |
| `native/internal/protocols/` | The sing-box protocols in this build |
| `native/internal/status/`, `version/` | Status codes and build information |
| `native/tests/testpeer/` | Local proxy and echo servers for tests |
| `examples/`, `tests/` | Rust example, and contract tests in Rust and C |
| `tools/` | Native builds, binding generation, and C checks |

Each layer uses only the one after it. Import and dialing share the function that creates a sing-box instance, so a dialer accepts every proxy that import returns.

## Checks

You need Go 1.26 or later, stable Rust, and a C compiler. The header check needs Clang, the bindings need libclang, and the C test needs `jq`.

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo run -p wlbox-bindgen -- --check
tools/check-header.sh
tools/test-c.sh
```

Run the Go checks from `native/`:

```sh
go vet -tags "$(cat BUILD_TAGS)" ./...
go test -tags "$(cat BUILD_TAGS)" -ldflags "$(cat LDFLAGS)" ./...
```

For the race detector, add `-race -skip /vless/ -gcflags=all=-d=checkptr=0` to `go test`. The VLESS Vision code in sing-box's dependencies uses pointer arithmetic and shared counters that the race build rejects.

`tools/test-c.sh windows` runs the C test with a Windows DLL under Wine. It stops where [Wine can't start a dialer](platforms.md#windows).

## Change the C ABI

1. Edit `native/include/wlbox.h`, `native/cabi/wlbox.c`, and `native/cabi/exports.go`.
2. For an incompatible change, increase `WLBOX_ABI_VERSION`.
3. Run `cargo run -p wlbox-bindgen` to update `libbox-sys/src/bindings.rs`.

Status codes in `native/internal/status` match the header. Add new ones at the end, and don't renumber existing ones.

## Release

1. Set the version in `Cargo.toml` and in `native/internal/version/version.go`. The tests check that they match.
2. Update the tag in both READMEs.
3. Tag the commit as `v<version>`. Projects that use the library as a Git dependency select this tag.
