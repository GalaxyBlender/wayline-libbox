//go:build !with_quic

package protocols

import (
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/dns"
)

// Without with_quic the QUIC protocols are absent from the registry, so
// configurations using them fail validation instead of degrading.
func registerQUICOutbounds(*outbound.Registry) {}

func registerQUICTransports(*dns.TransportRegistry) {}
