package importer

import (
	stdjson "encoding/json"
	"io"
	"strings"

	"github.com/GalaxyBlender/wayline-libbox/native/internal/status"
)

// importable lists the outbound types taken from sing-box JSON. The others
// are groups and built-ins, which are not nodes, or need local programs,
// files or a chained outbound.
var importable = map[string]bool{
	"socks": true, "http": true, "shadowsocks": true, "vmess": true, "vless": true,
	"trojan": true, "hysteria": true, "hysteria2": true, "tuic": true, "anytls": true,
	"snell": true, "ssh": true,
}

var notNodes = map[string]bool{
	"direct": true, "block": true, "dns": true, "selector": true, "urltest": true,
}

// hostFields tie an outbound to the machine that wrote the configuration, such
// as its interfaces and DNS servers. They never describe the node.
var hostFields = []string{
	"bind_interface", "inet4_bind_address", "inet6_bind_address", "bind_address_no_port",
	"protect_path", "routing_mark", "netns", "domain_resolver", "domain_strategy",
	"network_strategy", "network_type", "fallback_network_type", "fallback_delay",
}

// parseSingBox reads a configuration, an outbound array or one outbound.
func parseSingBox(text string) (*batch, error) {
	decoder := stdjson.NewDecoder(strings.NewReader(text))
	decoder.UseNumber()
	var root any
	if decoder.Decode(&root) != nil {
		return nil, status.New(status.InvalidConfig, "invalid JSON")
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, status.New(status.InvalidConfig, "invalid JSON")
	}
	var entries []any
	switch root := root.(type) {
	case []any:
		entries = root
	case object:
		if outbounds, found := root["outbounds"].([]any); found {
			entries = outbounds
		} else if _, found := root["type"]; found {
			entries = []any{root}
		} else {
			return nil, status.New(status.InvalidConfig, "JSON holds no sing-box outbounds")
		}
	}
	collected := &batch{}
	for _, entry := range entries {
		outbound, ok := entry.(object)
		if !ok {
			collected.add("", candidate{}, malformed("outbound"))
			continue
		}
		name, _ := outbound["tag"].(string)
		kind, _ := outbound["type"].(string)
		if notNodes[kind] {
			continue
		}
		collected.add(name, candidate{outbound: outbound}, sanitize(kind, outbound))
	}
	return collected, nil
}

// sanitize removes host-specific fields and rejects outbounds that would use
// local files or another outbound of the source configuration.
func sanitize(kind string, outbound object) error {
	if !importable[kind] {
		return unsupported("outbound type")
	}
	if _, found := outbound["detour"]; found {
		return unsupported("chained outbound")
	}
	if _, found := outbound["realm"]; found {
		return unsupported("Hysteria realm")
	}
	for _, field := range hostFields {
		delete(outbound, field)
	}
	if hasFilePath(outbound) {
		return unsupported("local file path")
	}
	if tls, found := outbound["tls"].(object); found {
		if _, spoofed := tls["spoof"]; spoofed {
			return unsupported("TLS spoofing")
		}
		for _, field := range []string{"engine", "kernel_tx", "kernel_rx"} {
			delete(tls, field)
		}
	}
	if kind == "shadowsocks" {
		plugin, _ := outbound["plugin"].(string)
		options, _ := outbound["plugin_opts"].(string)
		return shadowsocksPlugin(outbound, plugin, options)
	}
	return nil
}

// hasFilePath finds fields such as certificate_path at any depth.
func hasFilePath(value any) bool {
	switch value := value.(type) {
	case object:
		for key, item := range value {
			if strings.HasSuffix(strings.ToLower(key), "_path") && toString(item) != "" || hasFilePath(item) {
				return true
			}
		}
	case []any:
		for _, item := range value {
			if hasFilePath(item) {
				return true
			}
		}
	}
	return false
}
