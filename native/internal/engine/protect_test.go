package engine

import (
	"testing"

	"github.com/GalaxyBlender/wayline-libbox/native/internal/status"
)

func TestProtectTurnsPanicIntoInternalError(t *testing.T) {
	_, err := protect(func() (int, error) { panic("procedure not found") })
	if status.Classify(err) != status.Internal || err.Error() != "sing-box panicked: procedure not found" {
		t.Fatalf("got %v", err)
	}
	if value, err := protect(func() (int, error) { return 7, nil }); value != 7 || err != nil {
		t.Fatalf("got %d %v", value, err)
	}
}
