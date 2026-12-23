package main

import (
	"sync"

	"github.com/GalaxyBlender/wayline-libbox/native/internal/engine"
)

// handles maps ABI ids to live objects. Ids increase monotonically and are
// never reused, so a stale id is reported as an invalid handle rather than
// reaching an unrelated object.
var handles = struct {
	sync.Mutex
	next    uint64
	dialers map[uint64]*engine.Dialer
	streams map[uint64]*engine.Stream
	packets map[uint64]*engine.Packet
}{
	dialers: make(map[uint64]*engine.Dialer),
	streams: make(map[uint64]*engine.Stream),
	packets: make(map[uint64]*engine.Packet),
}

func insertHandle[T any](table map[uint64]T, value T) uint64 {
	handles.Lock()
	defer handles.Unlock()
	handles.next++
	table[handles.next] = value
	return handles.next
}

func lookupHandle[T any](table map[uint64]T, id uint64) (T, bool) {
	handles.Lock()
	defer handles.Unlock()
	value, found := table[id]
	return value, found
}

func removeHandle[T any](table map[uint64]T, id uint64) (T, bool) {
	handles.Lock()
	defer handles.Unlock()
	value, found := table[id]
	delete(table, id)
	return value, found
}
