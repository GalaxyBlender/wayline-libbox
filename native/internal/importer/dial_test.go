package importer_test

import (
	"bytes"
	stdjson "encoding/json"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"

	"github.com/GalaxyBlender/wayline-libbox/native/internal/engine"
	"github.com/GalaxyBlender/wayline-libbox/native/internal/importer"
	"github.com/GalaxyBlender/wayline-libbox/native/tests/testpeer"
)

// Imports each protocol's link and carries TCP and UDP through a real server.
func TestImportedLinksCarryTraffic(t *testing.T) {
	peer, err := testpeer.Start()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(peer.Close)
	result, err := importer.Parse([]byte(strings.Join(peer.Links, "\n")))
	if err != nil || len(result.Proxies) != len(peer.Links) {
		t.Fatalf("import: %v, skipped %+v", err, result)
	}
	var outbounds []map[string]any
	for _, proxy := range result.Proxies {
		var outbound map[string]any
		if err := stdjson.Unmarshal(proxy.Outbound, &outbound); err != nil {
			t.Fatal(err)
		}
		outbound["tag"] = proxy.Name
		outbounds = append(outbounds, outbound)
	}
	config, _ := stdjson.Marshal(map[string]any{"outbounds": outbounds})
	dialer, err := engine.OpenDialer(config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		done := make(chan error, 1)
		_ = dialer.Close(0, func(err error) { done <- err })
		<-done
	})
	for _, proxy := range result.Proxies {
		t.Run(proxy.Name+"/tcp", func(t *testing.T) { echoTCP(t, dialer, proxy.Name, peer.TCPEcho) })
		t.Run(proxy.Name+"/end", func(t *testing.T) { endTCP(t, dialer, proxy.Name) })
		t.Run(proxy.Name+"/udp", func(t *testing.T) { echoUDP(t, dialer, proxy.Name, peer.UDPEcho) })
	}
}

func wait(t *testing.T, done <-chan error, step string) {
	t.Helper()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("%s: %v", step, err)
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("%s timed out", step)
	}
}

func echoTCP(t *testing.T, dialer *engine.Dialer, tag, target string) {
	var stream *engine.Stream
	done := make(chan error, 1)
	if _, err := dialer.ConnectTCP(tag, M.ParseSocksaddr(target), 5*time.Second, func(s *engine.Stream, err error) {
		stream = s
		done <- err
	}); err != nil {
		t.Fatal(err)
	}
	wait(t, done, "connect")
	defer stream.Close()
	payload := bytes.Repeat([]byte("wlbox"), 20_000)
	if err := stream.Write(bytes.Clone(payload), func(_ int, err error) { done <- err }); err != nil {
		t.Fatal(err)
	}
	var echoed []byte
	read := make(chan error, 1)
	for len(echoed) < len(payload) {
		if err := stream.Read(engine.MaxReadSize, func(data []byte, err error) {
			if err == nil && len(data) == 0 {
				err = fmt.Errorf("early end of stream after %d bytes", len(echoed))
			}
			echoed = append(echoed, data...)
			read <- err
		}); err != nil {
			t.Fatal(err)
		}
		wait(t, read, "read")
	}
	wait(t, done, "write")
	if !bytes.Equal(echoed, payload) {
		t.Fatal("echo differs")
	}
	if err := stream.ShutdownWrite(func(err error) { done <- err }); err != nil {
		t.Logf("half-close: %v", err)
		return
	}
	wait(t, done, "half-close")
	if err := stream.Read(16, func(data []byte, err error) {
		if err == nil && len(data) != 0 {
			err = fmt.Errorf("unexpected data")
		}
		read <- err
	}); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-read:
		t.Logf("end after half-close: %v", err)
	case <-time.After(2 * time.Second):
		t.Log("half-close is not relayed")
	}
}

// endTCP checks that the target closing its connection ends the stream without
// an error, after everything it sent.
func endTCP(t *testing.T, dialer *engine.Dialer, tag string) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = conn.Read(make([]byte, 1))
		_, _ = conn.Write([]byte("bye"))
	}()
	var stream *engine.Stream
	done := make(chan error, 1)
	if _, err := dialer.ConnectTCP(tag, M.ParseSocksaddr(listener.Addr().String()), 5*time.Second, func(s *engine.Stream, err error) {
		stream = s
		done <- err
	}); err != nil {
		t.Fatal(err)
	}
	wait(t, done, "connect")
	defer stream.Close()
	if err := stream.Write([]byte("?"), func(_ int, err error) { done <- err }); err != nil {
		t.Fatal(err)
	}
	wait(t, done, "write")
	var received []byte
	for ended := false; !ended; {
		if err := stream.Read(16, func(data []byte, err error) {
			received = append(received, data...)
			ended = len(data) == 0
			done <- err
		}); err != nil {
			t.Fatal(err)
		}
		wait(t, done, "read")
	}
	if string(received) != "bye" {
		t.Fatalf("received %q", received)
	}
}

func echoUDP(t *testing.T, dialer *engine.Dialer, tag, target string) {
	var session *engine.Packet
	done := make(chan error, 1)
	if _, err := dialer.OpenUDP(tag, M.ParseSocksaddr(target), 5*time.Second, func(p *engine.Packet, err error) {
		session = p
		done <- err
	}); err != nil {
		t.Fatal(err)
	}
	wait(t, done, "open")
	defer session.Close()
	if err := session.Send(nil, []byte("ping"), func(_ int, err error) { done <- err }); err != nil {
		t.Fatal(err)
	}
	wait(t, done, "send")
	if err := session.Recv(engine.MaxDatagramSize, func(data []byte, from M.Socksaddr, err error) {
		if err == nil && (string(data) != "ping" || from.String() != target) {
			err = fmt.Errorf("received %q from %s", data, from)
		}
		done <- err
	}); err != nil {
		t.Fatal(err)
	}
	wait(t, done, "receive")
}
