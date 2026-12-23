package engine

import (
	"bytes"
	"fmt"
	"net"
	"strconv"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"

	"github.com/GalaxyBlender/wayline-libbox/native/internal/status"
	"github.com/GalaxyBlender/wayline-libbox/native/tests/testpeer"
)

func startPeer(t *testing.T) *testpeer.Peer {
	t.Helper()
	peer, err := testpeer.Start()
	if err != nil {
		t.Fatalf("start peer: %v", err)
	}
	t.Cleanup(peer.Close)
	return peer
}

func socksConfig(peer *testpeer.Peer, password string) []byte {
	host, port, _ := net.SplitHostPort(peer.SOCKS)
	return fmt.Appendf(nil, `{"outbounds":[{"type":"socks","tag":"proxy","server":%q,"server_port":%s,"username":%q,"password":%q}]}`,
		host, port, peer.Username, password)
}

func openDialer(t *testing.T, config []byte) *Dialer {
	t.Helper()
	d, err := OpenDialer(config)
	if err != nil {
		t.Fatalf("open dialer: %v", err)
	}
	t.Cleanup(func() { closeDialer(t, d, 0) })
	return d
}

func closeDialer(t *testing.T, d *Dialer, drain time.Duration) {
	t.Helper()
	done := make(chan error, 1)
	if err := d.Close(drain, func(err error) { done <- err }); err != nil {
		if status.Classify(err) == status.Closed {
			return
		}
		t.Fatalf("close: %v", err)
	}
	if err := <-done; err != nil {
		t.Fatalf("close completion: %v", err)
	}
}

func addr(t *testing.T, hostport string) M.Socksaddr {
	t.Helper()
	host, port, err := net.SplitHostPort(hostport)
	if err != nil {
		t.Fatal(err)
	}
	value, _ := strconv.Atoi(port)
	return M.ParseSocksaddrHostPort(host, uint16(value))
}

func connect(t *testing.T, d *Dialer, tag string, dest M.Socksaddr) (*Stream, error) {
	t.Helper()
	type result struct {
		stream *Stream
		err    error
	}
	done := make(chan result, 1)
	_, err := d.ConnectTCP(tag, dest, 5*time.Second, func(s *Stream, err error) { done <- result{s, err} })
	if err != nil {
		return nil, err
	}
	r := <-done
	return r.stream, r.err
}

func write(t *testing.T, s *Stream, data []byte) {
	t.Helper()
	done := make(chan error, 1)
	if err := s.Write(bytes.Clone(data), func(n int, err error) {
		if err == nil && n != len(data) {
			err = fmt.Errorf("short write %d", n)
		}
		done <- err
	}); err != nil {
		t.Fatalf("submit write: %v", err)
	}
	if err := <-done; err != nil {
		t.Fatalf("write: %v", err)
	}
}

func read(t *testing.T, s *Stream) ([]byte, error) {
	t.Helper()
	type result struct {
		data []byte
		err  error
	}
	done := make(chan result, 1)
	if err := s.Read(MaxReadSize, func(data []byte, err error) { done <- result{bytes.Clone(data), err} }); err != nil {
		return nil, err
	}
	r := <-done
	return r.data, r.err
}

func TestTCPRoundTripAndHalfClose(t *testing.T) {
	peer := startPeer(t)
	d := openDialer(t, socksConfig(peer, peer.Password))
	s, err := connect(t, d, "proxy", addr(t, peer.TCPEcho))
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer s.Close()

	write(t, s, []byte("hello"))
	var got []byte
	for len(got) < 5 {
		data, err := read(t, s)
		if err != nil || len(data) == 0 {
			t.Fatalf("read: %q %v", data, err)
		}
		got = append(got, data...)
	}
	if string(got) != "hello" {
		t.Fatalf("echo = %q", got)
	}

	done := make(chan error, 1)
	if err := s.ShutdownWrite(func(err error) { done <- err }); err != nil {
		t.Fatalf("shutdown: %v", err)
	}
	if err := <-done; err != nil {
		t.Fatalf("shutdown completion: %v", err)
	}
	data, err := read(t, s)
	if err != nil || len(data) != 0 {
		t.Fatalf("expected EOF, got %q %v", data, err)
	}
}

func TestDomainTargetIsResolvedByProxy(t *testing.T) {
	peer := startPeer(t)
	d := openDialer(t, socksConfig(peer, peer.Password))
	_, port, _ := net.SplitHostPort(peer.TCPEcho)
	value, _ := strconv.Atoi(port)
	s, err := connect(t, d, "proxy", M.Socksaddr{Fqdn: "localhost", Port: uint16(value)})
	if err != nil {
		t.Fatalf("connect by domain: %v", err)
	}
	defer s.Close()
	write(t, s, []byte("x"))
	if data, err := read(t, s); err != nil || string(data) != "x" {
		t.Fatalf("read: %q %v", data, err)
	}
}

func TestUDPRoundTrip(t *testing.T) {
	peer := startPeer(t)
	d := openDialer(t, socksConfig(peer, peer.Password))
	target := addr(t, peer.UDPEcho)
	opened := make(chan *Packet, 1)
	if _, err := d.OpenUDP("proxy", target, 5*time.Second, func(p *Packet, err error) {
		if err != nil {
			t.Errorf("open udp: %v", err)
		}
		opened <- p
	}); err != nil {
		t.Fatalf("submit open udp: %v", err)
	}
	p := <-opened
	if p == nil {
		t.FailNow()
	}
	defer p.Close()

	sent := make(chan error, 1)
	if err := p.Send(nil, []byte("ping"), func(_ int, err error) { sent <- err }); err != nil {
		t.Fatalf("send: %v", err)
	}
	if err := <-sent; err != nil {
		t.Fatalf("send completion: %v", err)
	}
	type datagram struct {
		data []byte
		from M.Socksaddr
		err  error
	}
	received := make(chan datagram, 1)
	if err := p.Recv(MaxDatagramSize, func(data []byte, from M.Socksaddr, err error) {
		received <- datagram{bytes.Clone(data), from, err}
	}); err != nil {
		t.Fatalf("recv: %v", err)
	}
	select {
	case got := <-received:
		if got.err != nil || string(got.data) != "ping" {
			t.Fatalf("recv = %q %v", got.data, got.err)
		}
		if got.from.String() != target.String() {
			t.Fatalf("source = %s, want %s", got.from, target)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no datagram")
	}
}

func TestRejectsUnknownTagAndDependency(t *testing.T) {
	peer := startPeer(t)
	d := openDialer(t, socksConfig(peer, peer.Password))
	if _, err := d.ConnectTCP("direct", addr(t, peer.TCPEcho), time.Second, func(*Stream, error) {}); status.Classify(err) != status.NotFound {
		t.Fatalf("unknown tag: %v", err)
	}
	_, err := OpenDialer([]byte(`{"outbounds":[{"type":"selector","tag":"group","outbounds":["direct"]}]}`))
	if status.Classify(err) != status.InvalidConfig {
		t.Fatalf("unknown dependency: %v", err)
	}
	_, err = OpenDialer([]byte(`{"outbounds":[{"type":"direct","tag":"d"}]}`))
	if status.Classify(err) != status.InvalidConfig {
		t.Fatalf("direct outbound must be unavailable: %v", err)
	}
	_, err = OpenDialer([]byte(`{"outbounds":[],"inbounds":[]}`))
	if status.Classify(err) != status.InvalidConfig {
		t.Fatalf("unknown field: %v", err)
	}
}

func TestAuthFailureDoesNotFallBack(t *testing.T) {
	peer := startPeer(t)
	d := openDialer(t, socksConfig(peer, "wrong"))
	s, err := connect(t, d, "proxy", addr(t, peer.TCPEcho))
	if err == nil {
		// Some outbounds defer the handshake to the first write.
		write(t, s, []byte("x"))
		_, err = read(t, s)
		s.Close()
	}
	if err == nil {
		t.Fatal("authentication failure was not reported")
	}
}

func TestCancelConnect(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close() // accepts nothing: SOCKS handshake hangs
	d := openDialer(t, fmt.Appendf(nil, `{"outbounds":[{"type":"socks","tag":"proxy","server":"127.0.0.1","server_port":%d}]}`,
		listener.Addr().(*net.TCPAddr).Port))
	done := make(chan error, 1)
	id, err := d.ConnectTCP("proxy", M.ParseSocksaddrHostPort("127.0.0.1", 9), 0, func(s *Stream, err error) {
		if s != nil {
			s.Close()
		}
		done <- err
	})
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)
	if !CancelOp(id) {
		t.Fatal("op not pending")
	}
	select {
	case err := <-done:
		if status.Classify(err) != status.Cancelled {
			t.Fatalf("cancel: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("cancel did not complete")
	}
	if CancelOp(id) {
		t.Fatal("completed op still cancellable")
	}
}

func TestCloseCompletesPendingOperations(t *testing.T) {
	peer := startPeer(t)
	d, err := OpenDialer(socksConfig(peer, peer.Password))
	if err != nil {
		t.Fatal(err)
	}
	s, err := connect(t, d, "proxy", addr(t, peer.TCPEcho))
	if err != nil {
		t.Fatal(err)
	}
	readDone := make(chan error, 1)
	if err := s.Read(16, func(_ []byte, err error) { readDone <- err }); err != nil {
		t.Fatal(err)
	}
	if err := s.Read(16, func([]byte, error) {}); status.Classify(err) != status.Busy {
		t.Fatalf("second read: %v", err)
	}
	closed := make(chan error, 1)
	if err := d.Close(20*time.Millisecond, func(err error) { closed <- err }); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ConnectTCP("proxy", addr(t, peer.TCPEcho), time.Second, func(*Stream, error) {}); status.Classify(err) != status.Closed {
		t.Fatalf("connect after close: %v", err)
	}
	select {
	case err := <-closed:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("close did not complete")
	}
	// The pending read completed before the close completion ran.
	select {
	case err := <-readDone:
		if status.Classify(err) != status.Closed {
			t.Fatalf("pending read: %v", err)
		}
	default:
		t.Fatal("pending read callback did not run before close completion")
	}
	if err := s.Read(16, func([]byte, error) {}); status.Classify(err) != status.Closed {
		t.Fatalf("read after close: %v", err)
	}
}
