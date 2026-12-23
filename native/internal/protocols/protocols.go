// Package protocols assembles the sing-box registries for this library.
//
// The Dialer build registers outbounds and the DNS transports they need to
// resolve proxy servers. It never registers inbounds, endpoints, services or
// TUN, so a Dialer configuration cannot open listeners or touch system routes.
package protocols

import (
	"context"
	"slices"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter/certificate"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/adapter/service"
	"github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/dns/transport"
	"github.com/sagernet/sing-box/dns/transport/hosts"
	"github.com/sagernet/sing-box/dns/transport/local"
	"github.com/sagernet/sing-box/protocol/anytls"
	"github.com/sagernet/sing-box/protocol/group"
	"github.com/sagernet/sing-box/protocol/http"
	"github.com/sagernet/sing-box/protocol/shadowsocks"
	"github.com/sagernet/sing-box/protocol/shadowtls"
	"github.com/sagernet/sing-box/protocol/snell"
	"github.com/sagernet/sing-box/protocol/socks"
	"github.com/sagernet/sing-box/protocol/ssh"
	"github.com/sagernet/sing-box/protocol/tor"
	"github.com/sagernet/sing-box/protocol/trojan"
	"github.com/sagernet/sing-box/protocol/vless"
	"github.com/sagernet/sing-box/protocol/vmess"
)

// DialerContext returns ctx carrying the registries of the Dialer build.
func DialerContext(ctx context.Context) context.Context {
	return box.Context(
		ctx,
		inbound.NewRegistry(),
		dialerOutbounds(),
		endpoint.NewRegistry(),
		dialerDNSTransports(),
		service.NewRegistry(),
		certificate.NewRegistry(),
	)
}

// DialerOutboundTypes lists the outbound types a Dialer accepts, sorted.
func DialerOutboundTypes() []string {
	types := dialerOutbounds().OptionTypes()
	slices.Sort(types)
	return types
}

func dialerOutbounds() *outbound.Registry {
	registry := outbound.NewRegistry()

	group.RegisterSelector(registry)
	group.RegisterURLTest(registry)

	socks.RegisterOutbound(registry)
	http.RegisterOutbound(registry)
	shadowsocks.RegisterOutbound(registry)
	snell.RegisterOutbound(registry)
	vmess.RegisterOutbound(registry)
	trojan.RegisterOutbound(registry)
	tor.RegisterOutbound(registry)
	ssh.RegisterOutbound(registry)
	shadowtls.RegisterOutbound(registry)
	vless.RegisterOutbound(registry)
	anytls.RegisterOutbound(registry)

	registerQUICOutbounds(registry)
	return registry
}

func dialerDNSTransports() *dns.TransportRegistry {
	registry := dns.NewTransportRegistry()

	transport.RegisterTCP(registry)
	transport.RegisterUDP(registry)
	transport.RegisterTLS(registry)
	transport.RegisterHTTPS(registry)
	hosts.RegisterTransport(registry)
	local.RegisterTransport(registry)

	registerQUICTransports(registry)
	return registry
}
