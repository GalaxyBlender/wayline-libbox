package engine

import (
	"context"
	"strconv"
	"sync"
	"sync/atomic"
)

// OpID identifies a pending connect so the host can cancel it. IDs are never
// reused within a process.
type OpID uint64

var (
	nextOp     atomic.Uint64
	pendingOps sync.Map // OpID -> context.CancelFunc
)

func registerOp(cancel context.CancelFunc) OpID {
	id := OpID(nextOp.Add(1))
	pendingOps.Store(id, cancel)
	return id
}

func unregisterOp(id OpID) {
	pendingOps.Delete(id)
}

// CancelOp requests cancellation of a pending connect. It reports false when
// the operation is unknown or already completing; the operation's done
// function still runs exactly once either way.
func CancelOp(id OpID) bool {
	cancel, found := pendingOps.Load(id)
	if !found {
		return false
	}
	cancel.(context.CancelFunc)()
	return true
}

func itoa(i int) string { return strconv.Itoa(i) }

func quote(s string) string { return strconv.Quote(s) }

func nonNil(values []string) []string {
	if values == nil {
		return []string{}
	}
	return append([]string(nil), values...)
}
