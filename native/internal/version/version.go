// Package version reports what this build of the library contains.
package version

import (
	"runtime"
	"runtime/debug"

	"github.com/GalaxyBlender/wayline-libbox/native/internal/protocols"
)

// Library is the library release. It equals the Cargo workspace version; the
// Rust contract tests check that.
const Library = "0.1.0"

const singBoxModule = "github.com/sagernet/sing-box"

type BuildInfo struct {
	LibraryVersion string   `json:"library_version"`
	ABIVersion     uint32   `json:"abi_version"`
	SingBoxVersion string   `json:"sing_box_version"`
	GoVersion      string   `json:"go_version"`
	Features       []string `json:"features"`
	OutboundTypes  []string `json:"outbound_types"`
}

func Info(abiVersion uint32) BuildInfo {
	singBox := "unknown"
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, dependency := range info.Deps {
			if dependency.Path == singBoxModule {
				singBox = dependency.Version
				if dependency.Replace != nil {
					singBox = dependency.Replace.Version
				}
			}
		}
	}
	return BuildInfo{
		LibraryVersion: Library,
		ABIVersion:     abiVersion,
		SingBoxVersion: singBox,
		GoVersion:      runtime.Version(),
		Features:       []string{"dialer", "import"},
		OutboundTypes:  protocols.DialerOutboundTypes(),
	}
}
