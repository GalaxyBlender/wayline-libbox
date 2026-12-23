package engine

import (
	"net"
	"sync"

	M "github.com/sagernet/sing/common/metadata"

	"github.com/GalaxyBlender/wayline-libbox/native/internal/status"
)

// MaxDatagramSize bounds a datagram sent or received through a session.
const MaxDatagramSize = 65535

// Packet is a UDP session through an outbound. Datagram boundaries and
// source addresses are preserved. One send and one receive may be pending.
type Packet struct {
	dialer *Dialer
	conn   net.PacketConn
	target M.Socksaddr

	mu        sync.Mutex
	closed    bool
	sending   bool
	receiving bool
}

func newPacket(d *Dialer, conn net.PacketConn, target M.Socksaddr) *Packet {
	return &Packet{dialer: d, conn: conn, target: target}
}

// Send sends data, which the session now owns, to dest or, when dest is
// nil, to the session's initial destination.
func (p *Packet) Send(dest *M.Socksaddr, data []byte, done func(int, error)) error {
	if len(data) == 0 || len(data) > MaxDatagramSize {
		return status.New(status.InvalidArgument, "datagram size must be between 1 and 65535")
	}
	target := p.target
	if dest != nil {
		if !dest.IsValid() || dest.Port == 0 {
			return status.New(status.InvalidArgument, "invalid destination")
		}
		target = *dest
	}
	if err := p.begin(&p.sending); err != nil {
		return err
	}
	go func() {
		defer p.dialer.callbacks.Done()
		n, err := protect(func() (int, error) { return p.conn.WriteTo(data, target) })
		err = p.finish(&p.sending, err)
		done(n, err)
	}()
	return nil
}

// Recv delivers one datagram of up to max bytes and its source. Longer
// datagrams are truncated. The slice is only valid during done.
func (p *Packet) Recv(max int, done func([]byte, M.Socksaddr, error)) error {
	if max <= 0 || max > MaxDatagramSize {
		return status.New(status.InvalidArgument, "receive size must be between 1 and 65535")
	}
	if err := p.begin(&p.receiving); err != nil {
		return err
	}
	go func() {
		defer p.dialer.callbacks.Done()
		buf := make([]byte, max)
		var from net.Addr
		n, err := protect(func() (n int, err error) {
			n, from, err = p.conn.ReadFrom(buf)
			return n, err
		})
		err = p.finish(&p.receiving, err)
		if err != nil {
			done(nil, M.Socksaddr{}, err)
			return
		}
		done(buf[:n], M.SocksaddrFromNet(from).Unwrap(), nil)
	}()
	return nil
}

// Close closes the session; pending operations complete with Closed.
func (p *Packet) Close() error {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil
	}
	p.closed = true
	p.mu.Unlock()
	err := p.conn.Close()
	p.dialer.release(p)
	return err
}

func (p *Packet) forceClose() { _ = p.Close() }

func (p *Packet) begin(slot *bool) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return status.New(status.Closed, "session is closed")
	}
	if *slot {
		return status.New(status.Busy, "operation already pending")
	}
	*slot = true
	p.dialer.callbacks.Add(1)
	return nil
}

func (p *Packet) finish(slot *bool, err error) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	*slot = false
	if err == nil {
		return nil
	}
	if p.closed {
		return status.New(status.Closed, "session is closed")
	}
	return status.Wrap(status.Classify(err), "session", err)
}
