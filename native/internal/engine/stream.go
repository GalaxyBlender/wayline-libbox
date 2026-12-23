package engine

import (
	"errors"
	"io"
	"net"
	"sync"

	N "github.com/sagernet/sing/common/network"

	"github.com/GalaxyBlender/wayline-libbox/native/internal/status"
)

// MaxReadSize bounds a single read or receive request.
const MaxReadSize = 64 * 1024

// writeChunk bounds one write to an outbound connection. Protocols frame
// writes with 16-bit lengths and rely on sing-box relaying in buffers of this
// size; AnyTLS corrupts the stream when given more than 65535 bytes.
const writeChunk = 32 * 1024

// Stream is a TCP connection through an outbound. It allows one pending read
// and one pending write (or write shutdown) at a time; further submissions
// fail with Busy, which bounds buffering per stream.
type Stream struct {
	dialer *Dialer
	conn   net.Conn

	mu       sync.Mutex
	closed   bool
	reading  bool
	writing  bool
	writeEOF bool
}

func newStream(d *Dialer, conn net.Conn) *Stream {
	return &Stream{dialer: d, conn: conn}
}

// Read delivers up to max bytes. An empty slice with a nil error is EOF.
// The slice is only valid during done.
func (s *Stream) Read(max int, done func([]byte, error)) error {
	if max <= 0 || max > MaxReadSize {
		return status.New(status.InvalidArgument, "read size must be between 1 and 65536")
	}
	if err := s.begin(&s.reading); err != nil {
		return err
	}
	go func() {
		defer s.dialer.callbacks.Done()
		buf := make([]byte, max)
		n, err := protect(func() (int, error) { return readSome(s.conn, buf) })
		if s.closedByPeer(err) {
			err = nil
		}
		err = s.finish(&s.reading, err)
		done(buf[:n], err)
	}()
	return nil
}

// Write writes all of data, which the stream now owns.
func (s *Stream) Write(data []byte, done func(int, error)) error {
	if len(data) == 0 {
		return status.New(status.InvalidArgument, "write needs data")
	}
	s.mu.Lock()
	writeEOF := s.writeEOF
	s.mu.Unlock()
	if writeEOF {
		return status.New(status.Closed, "write side is shut down")
	}
	if err := s.begin(&s.writing); err != nil {
		return err
	}
	go func() {
		defer s.dialer.callbacks.Done()
		n, err := protect(func() (int, error) { return writeAll(s.conn, data) })
		err = s.finish(&s.writing, err)
		done(n, err)
	}()
	return nil
}

// ShutdownWrite half-closes the stream after pending writes. Outbounds whose
// connection cannot half-close report Unsupported without a callback.
func (s *Stream) ShutdownWrite(done func(error)) error {
	closer, supported := N.UnwrapWriter(s.conn).(N.WriteCloser)
	if !supported {
		return status.New(status.Unsupported, "outbound connection cannot half-close")
	}
	if err := s.begin(&s.writing); err != nil {
		return err
	}
	s.mu.Lock()
	s.writeEOF = true
	s.mu.Unlock()
	go func() {
		defer s.dialer.callbacks.Done()
		err := s.finish(&s.writing, protectErr(closer.CloseWrite))
		done(err)
	}()
	return nil
}

// Close closes the stream; pending operations complete with Closed.
func (s *Stream) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	s.mu.Unlock()
	err := s.conn.Close()
	s.dialer.release(s)
	return err
}

func (s *Stream) forceClose() { _ = s.Close() }

func (s *Stream) begin(slot *bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return status.New(status.Closed, "stream is closed")
	}
	if *slot {
		return status.New(status.Busy, "operation already pending")
	}
	*slot = true
	s.dialer.callbacks.Add(1)
	return nil
}

// finish frees the slot before the callback runs, so the callback may submit
// the next operation, and reports failures after Close as Closed.
func (s *Stream) finish(slot *bool, err error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	*slot = false
	if err == nil {
		return nil
	}
	if s.closed {
		return status.New(status.Closed, "stream is closed")
	}
	return status.Wrap(status.Classify(err), "stream", err)
}

func writeAll(conn net.Conn, data []byte) (int, error) {
	written := 0
	for written < len(data) {
		n, err := conn.Write(data[written:min(written+writeChunk, len(data))])
		written += n
		if err != nil {
			return written, err
		}
	}
	return written, nil
}

// closedByPeer reports whether a failed read marks the end of the stream.
// AnyTLS reports the peer's end of stream as net.ErrClosed instead of io.EOF,
// and does the same when its session ends, so the two can't be told apart.
// sing-box's own relay ends the connection normally in both cases.
func (s *Stream) closedByPeer(err error) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return !s.closed && errors.Is(err, net.ErrClosed)
}

func readSome(conn net.Conn, buf []byte) (int, error) {
	for {
		n, err := conn.Read(buf)
		if n > 0 {
			return n, nil
		}
		if errors.Is(err, io.EOF) {
			return 0, nil
		}
		if err != nil {
			return 0, err
		}
	}
}
