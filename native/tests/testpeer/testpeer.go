// Package testpeer runs local proxy servers and echo targets for contract
// tests. It is test infrastructure: it uses fixed test credentials and binds
// loopback only.
package testpeer

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"syscall"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter/certificate"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/adapter/service"
	"github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/dns/transport/local"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/anytls"
	"github.com/sagernet/sing-box/protocol/direct"
	"github.com/sagernet/sing-box/protocol/http"
	"github.com/sagernet/sing-box/protocol/hysteria"
	"github.com/sagernet/sing-box/protocol/hysteria2"
	"github.com/sagernet/sing-box/protocol/shadowsocks"
	"github.com/sagernet/sing-box/protocol/socks"
	"github.com/sagernet/sing-box/protocol/trojan"
	"github.com/sagernet/sing-box/protocol/tuic"
	"github.com/sagernet/sing-box/protocol/vless"
	"github.com/sagernet/sing-box/protocol/vmess"
	"github.com/sagernet/sing/common/json"
)

const (
	Username = "wlbox-user"
	Password = "wlbox-test-password"
	UUID     = "5f6b6b0e-3a0e-4f0c-9c57-0d1f0d7a1b2c"
)

// Peer describes running servers. Addresses are host:port on loopback.
type Peer struct {
	SOCKS    string `json:"socks"`
	HTTP     string `json:"http"`
	TCPEcho  string `json:"tcp_echo"`
	UDPEcho  string `json:"udp_echo"`
	Username string `json:"username"`
	Password string `json:"password"`
	// Links reach one server per protocol, named after the protocol.
	Links []string `json:"links"`

	closers []func() error
}

// Start runs the servers on free ports. Another process can take a port
// between choosing and binding it, so it tries again on new ones.
func Start() (*Peer, error) {
	for attempt := 1; ; attempt++ {
		peer := &Peer{Username: Username, Password: Password}
		err := peer.start()
		if err == nil {
			return peer, nil
		}
		peer.Close()
		if attempt == 5 || !errors.Is(err, syscall.EADDRINUSE) {
			return nil, err
		}
	}
}

func (peer *Peer) start() error {
	tcpEcho, err := startTCPEcho()
	if err != nil {
		return err
	}
	peer.TCPEcho = tcpEcho.Addr().String()
	peer.closers = append(peer.closers, tcpEcho.Close)

	udpEcho, err := startUDPEcho()
	if err != nil {
		return err
	}
	peer.UDPEcho = udpEcho.LocalAddr().String()
	peer.closers = append(peer.closers, udpEcho.Close)

	var ports [11]int
	for i := range ports {
		if ports[i], err = freePort(); err != nil {
			return err
		}
	}
	peer.SOCKS = fmt.Sprintf("127.0.0.1:%d", ports[0])
	peer.HTTP = fmt.Sprintf("127.0.0.1:%d", ports[1])
	peer.Links = links(ports[2:])
	tls, err := serverTLS()
	if err != nil {
		return err
	}

	config := fmt.Sprintf(`{
  "log": {"disabled": true},
  "inbounds": [
    {"type": "socks", "tag": "socks", "listen": "127.0.0.1", "listen_port": %[1]d,
     "users": [{"username": %[12]q, "password": %[13]q}]},
    {"type": "http", "tag": "http", "listen": "127.0.0.1", "listen_port": %[2]d,
     "users": [{"username": %[12]q, "password": %[13]q}]},
    {"type": "shadowsocks", "tag": "ss", "listen": "127.0.0.1", "listen_port": %[3]d,
     "method": "aes-128-gcm", "password": %[13]q},
    {"type": "vmess", "tag": "vmess", "listen": "127.0.0.1", "listen_port": %[4]d,
     "users": [{"uuid": %[14]q}], "transport": {"type": "ws", "path": "/vmess"}},
    {"type": "vless", "tag": "vless", "listen": "127.0.0.1", "listen_port": %[5]d,
     "users": [{"uuid": %[14]q, "flow": "xtls-rprx-vision"}], "tls": %[15]s},
    {"type": "vless", "tag": "vless-grpc", "listen": "127.0.0.1", "listen_port": %[6]d,
     "users": [{"uuid": %[14]q}], "tls": %[15]s, "transport": {"type": "grpc", "service_name": "wlbox"}},
    {"type": "trojan", "tag": "trojan", "listen": "127.0.0.1", "listen_port": %[7]d,
     "users": [{"password": %[13]q}], "tls": %[15]s},
    {"type": "anytls", "tag": "anytls", "listen": "127.0.0.1", "listen_port": %[8]d,
     "users": [{"password": %[13]q}], "tls": %[15]s},
    {"type": "hysteria", "tag": "hysteria", "listen": "127.0.0.1", "listen_port": %[9]d,
     "up_mbps": 100, "down_mbps": 100, "users": [{"auth_str": %[13]q}], "tls": %[16]s},
    {"type": "hysteria2", "tag": "hysteria2", "listen": "127.0.0.1", "listen_port": %[10]d,
     "users": [{"password": %[13]q}], "obfs": {"type": "salamander", "password": "obfs"}, "tls": %[16]s},
    {"type": "tuic", "tag": "tuic", "listen": "127.0.0.1", "listen_port": %[11]d,
     "users": [{"uuid": %[14]q, "password": %[13]q}], "tls": %[16]s}
  ],
  "outbounds": [{"type": "direct", "tag": "direct"}]
}`, ports[0], ports[1], ports[2], ports[3], ports[4], ports[5], ports[6], ports[7], ports[8], ports[9], ports[10],
		Username, Password, UUID, tls(), tls("h3", "hysteria"))
	ctx := box.Context(context.Background(), inbounds(), outbounds(), endpoint.NewRegistry(), dnsTransports(), service.NewRegistry(), certificate.NewRegistry())
	options, err := json.UnmarshalExtendedContext[option.Options](ctx, []byte(config))
	if err != nil {
		return err
	}
	instance, err := box.New(box.Options{Context: ctx, Options: options})
	if err != nil {
		return err
	}
	peer.closers = append(peer.closers, instance.Close)
	return instance.Start()
}

func (p *Peer) Close() {
	for i := len(p.closers) - 1; i >= 0; i-- {
		_ = p.closers[i]()
	}
	p.closers = nil
}

func links(ports []int) []string {
	encode := base64.RawURLEncoding.EncodeToString
	return []string{
		fmt.Sprintf("ss://%s@127.0.0.1:%d#shadowsocks", encode([]byte("aes-128-gcm:"+Password)), ports[0]),
		"vmess://" + base64.StdEncoding.EncodeToString(fmt.Appendf(nil,
			`{"v":"2","ps":"vmess","add":"127.0.0.1","port":"%d","id":%q,"aid":0,"net":"ws","path":"/vmess"}`, ports[1], UUID)),
		fmt.Sprintf("vless://%s@127.0.0.1:%d?security=tls&sni=localhost&allowInsecure=1&fp=chrome&flow=xtls-rprx-vision#vless", UUID, ports[2]),
		fmt.Sprintf("vless://%s@127.0.0.1:%d?security=tls&sni=localhost&allowInsecure=1&type=grpc&serviceName=wlbox#vless-grpc", UUID, ports[3]),
		fmt.Sprintf("trojan://%s@127.0.0.1:%d?sni=localhost&allowInsecure=1#trojan", Password, ports[4]),
		fmt.Sprintf("anytls://%s@127.0.0.1:%d?sni=localhost&insecure=1#anytls", Password, ports[5]),
		fmt.Sprintf("hysteria://127.0.0.1:%d?auth=%s&upmbps=100&downmbps=100&peer=localhost&insecure=1#hysteria", ports[6], Password),
		fmt.Sprintf("hysteria2://%s@127.0.0.1:%d?obfs=salamander&obfs-password=obfs&sni=localhost&insecure=1#hysteria2", Password, ports[7]),
		fmt.Sprintf("tuic://%s:%s@127.0.0.1:%d?congestion_control=bbr&sni=localhost&allow_insecure=1#tuic", UUID, Password, ports[8]),
	}
}

// serverTLS creates a self-signed certificate and returns a function that
// renders an inbound's TLS options for the given ALPN values.
func serverTLS() (func(alpn ...string) string, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	template := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		DNSNames:     []string{"localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	certificate, err := x509.CreateCertificate(rand.Reader, &template, &template, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	encodedKey, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	block := func(kind string, data []byte) string {
		return string(pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: data}))
	}
	return func(alpn ...string) string {
		encoded, err := json.Marshal(map[string]any{
			"enabled": true, "server_name": "localhost", "alpn": alpn,
			"certificate": block("CERTIFICATE", certificate), "key": block("PRIVATE KEY", encodedKey),
		})
		if err != nil {
			panic(err)
		}
		return string(encoded)
	}, nil
}

func inbounds() *inbound.Registry {
	registry := inbound.NewRegistry()
	socks.RegisterInbound(registry)
	http.RegisterInbound(registry)
	shadowsocks.RegisterInbound(registry)
	vmess.RegisterInbound(registry)
	vless.RegisterInbound(registry)
	trojan.RegisterInbound(registry)
	anytls.RegisterInbound(registry)
	hysteria.RegisterInbound(registry)
	hysteria2.RegisterInbound(registry)
	tuic.RegisterInbound(registry)
	return registry
}

func outbounds() *outbound.Registry {
	registry := outbound.NewRegistry()
	direct.RegisterOutbound(registry)
	return registry
}

func dnsTransports() *dns.TransportRegistry {
	registry := dns.NewTransportRegistry()
	local.RegisterTransport(registry)
	return registry
}

func freePort() (int, error) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer listener.Close()
	return listener.Addr().(*net.TCPAddr).Port, nil
}

// startTCPEcho echoes each connection until the client half-closes, then
// half-closes its own side, so clients can verify both directions of EOF.
func startTCPEcho() (net.Listener, error) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
				if tcp, ok := conn.(*net.TCPConn); ok {
					_ = tcp.CloseWrite()
				}
				_, _ = io.Copy(io.Discard, conn)
			}()
		}
	}()
	return listener, nil
}

func startUDPEcho() (net.PacketConn, error) {
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	go func() {
		buf := make([]byte, 65535)
		for {
			n, from, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = conn.WriteTo(buf[:n], from)
		}
	}()
	return conn, nil
}
