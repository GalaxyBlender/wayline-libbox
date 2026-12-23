// Command wlbox-testpeer runs loopback proxy servers and echo targets for the
// C and Rust contract tests. It prints one JSON line describing them and runs
// until standard input closes.
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"

	"github.com/GalaxyBlender/wayline-libbox/native/tests/testpeer"
)

func main() {
	peer, err := testpeer.Start()
	if err != nil {
		fmt.Fprintln(os.Stderr, "start test peer:", err)
		os.Exit(1)
	}
	defer peer.Close()
	if err := json.NewEncoder(os.Stdout).Encode(peer); err != nil {
		fmt.Fprintln(os.Stderr, "write test peer description:", err)
		os.Exit(1)
	}
	_, _ = io.Copy(io.Discard, os.Stdin)
}
