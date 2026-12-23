package engine

import (
	"fmt"

	"github.com/GalaxyBlender/wayline-libbox/native/internal/status"
)

// protect runs sing-box code on a goroutine the engine owns and turns a panic
// into an Internal error. A panic that crossed into the host would abort the
// whole host process; failing the one operation keeps the host in control.
func protect[T any](run func() (T, error)) (value T, err error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			err = status.New(status.Internal, fmt.Sprint("sing-box panicked: ", recovered))
		}
	}()
	return run()
}

func protectErr(run func() error) error {
	_, err := protect(func() (struct{}, error) { return struct{}{}, run() })
	return err
}
