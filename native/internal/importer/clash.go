package importer

import (
	"regexp"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/GalaxyBlender/wayline-libbox/native/internal/status"
)

var (
	clashProxies = regexp.MustCompile(`(?m)^proxies[ \t]*:`)
	clashEntry   = regexp.MustCompile(`(?m)^-[ \t]*(\{|name[ \t]*:|type[ \t]*:)`)
)

func looksLikeClash(text string) bool {
	return clashProxies.MatchString(text) || clashEntry.MatchString(text)
}

// clash is one entry of a Clash or Mihomo `proxies` list.
type clash struct{ fields object }

func (c clash) str(keys ...string) string {
	for _, key := range keys {
		if value := toString(c.fields[key]); value != "" {
			return value
		}
	}
	return ""
}

func (c clash) flag(key string) bool { return toBool(c.fields[key]) }

func (c clash) sub(key string) clash {
	fields, _ := c.fields[key].(object)
	return clash{fields}
}

func (c clash) list(key string) []string {
	switch value := c.fields[key].(type) {
	case []any:
		var items []string
		for _, item := range value {
			if text := toString(item); text != "" {
				items = append(items, text)
			}
		}
		return items
	default:
		return splitList(toString(value))
	}
}

// maxYAMLNodes bounds the expansion of YAML aliases.
const maxYAMLNodes = 1 << 20

// yamlReader converts YAML nodes to plain values, keeping scalars as written.
// Typed decoding would turn an ID such as 0123 or 1e5 into another number.
type yamlReader struct{ remaining int }

func (r *yamlReader) value(node *yaml.Node) any {
	if r.remaining--; r.remaining < 0 {
		return nil
	}
	switch node.Kind {
	case yaml.AliasNode:
		return r.value(node.Alias)
	case yaml.ScalarNode:
		if node.Tag == "!!null" {
			return nil
		}
		return node.Value
	case yaml.SequenceNode:
		items := make([]any, 0, len(node.Content))
		for _, item := range node.Content {
			items = append(items, r.value(item))
		}
		return items
	case yaml.MappingNode:
		fields := make(object, len(node.Content)/2)
		for i := 0; i+1 < len(node.Content); i += 2 {
			if node.Content[i].Tag == "!!merge" {
				r.merge(fields, r.value(node.Content[i+1]))
			}
		}
		for i := 0; i+1 < len(node.Content); i += 2 {
			if key := node.Content[i]; key.Tag != "!!merge" {
				fields[key.Value] = r.value(node.Content[i+1])
			}
		}
		return fields
	}
	return nil
}

func (r *yamlReader) merge(fields object, source any) {
	switch source := source.(type) {
	case object:
		for key, value := range source {
			if _, found := fields[key]; !found {
				fields[key] = value
			}
		}
	case []any:
		for _, item := range source {
			r.merge(fields, item)
		}
	}
}

func parseClash(text string) (*batch, error) {
	var document yaml.Node
	if yaml.Unmarshal([]byte(text), &document) != nil || len(document.Content) == 0 {
		return nil, status.New(status.InvalidConfig, "invalid Clash YAML")
	}
	list := document.Content[0]
	if list.Kind == yaml.MappingNode {
		root := list
		list = nil
		// The rest of the configuration is not read.
		for i := 0; i+1 < len(root.Content); i += 2 {
			if root.Content[i].Value == "proxies" {
				list = root.Content[i+1]
			}
		}
	}
	if list == nil {
		return nil, status.New(status.InvalidConfig, "invalid Clash YAML")
	}
	reader := &yamlReader{remaining: maxYAMLNodes}
	entries, _ := reader.value(list).([]any)
	if reader.remaining < 0 {
		return nil, status.New(status.InvalidConfig, "Clash YAML is too large")
	}
	collected := &batch{}
	for _, entry := range entries {
		fields, ok := entry.(object)
		if !ok {
			collected.add("", candidate{}, malformed("proxy entry"))
			continue
		}
		c := clash{fields}
		kind := c.str("type")
		if kind == "direct" || kind == "dns" || kind == "reject" {
			continue
		}
		outbound, err := c.convert(kind)
		collected.add(c.str("name"), candidate{outbound: outbound}, err)
	}
	return collected, nil
}

func (c clash) convert(kind string) (object, error) {
	if c.str("dialer-proxy") != "" {
		return nil, unsupported("chained outbound")
	}
	if c.str("fingerprint") != "" {
		return nil, unsupported("certificate pinning")
	}
	outbound := object{"server": strings.Trim(c.str("server"), "[]"), "server_port": c.fields["port"]}
	if ports := c.str("ports"); ports != "" && (kind == "hysteria" || kind == "hysteria2") {
		ranges, first, err := portRanges(ports)
		if err != nil {
			return nil, err
		}
		outbound["server_ports"] = ranges
		if c.str("port") == "" {
			outbound["server_port"] = first
		}
		// A range such as "15-30" is a randomized interval.
		if from, _, _ := strings.Cut(c.str("hop-interval"), "-"); toInt(from) > 0 {
			outbound["hop_interval"] = strings.TrimSpace(from) + "s"
		}
	}
	port, err := toPort(outbound["server_port"])
	if err != nil {
		return nil, err
	}
	outbound["server_port"] = port

	switch kind {
	case "ss":
		err = c.shadowsocks(outbound)
	case "socks5":
		outbound["type"], outbound["version"] = "socks", "5"
		if c.flag("tls") {
			return nil, unsupported("SOCKS5 over TLS")
		}
		c.login(outbound)
	case "http":
		outbound["type"] = "http"
		c.login(outbound)
		if headers := c.sub("headers").fields; len(headers) > 0 {
			outbound["headers"] = headers
		}
		err = c.stream(outbound, c.flag("tls"))
	case "vmess":
		outbound["type"], outbound["uuid"] = "vmess", c.str("uuid")
		outbound["security"] = "auto"
		if cipher := c.str("cipher"); cipher != "" {
			outbound["security"] = cipher
		}
		if aid := toInt(c.fields["alterId"]); aid > 0 {
			outbound["alter_id"] = aid
		}
		if c.flag("global-padding") {
			outbound["global_padding"] = true
		}
		if c.flag("authenticated-length") {
			outbound["authenticated_length"] = true
		}
		if err = packetEncoding(outbound, c.packetEncoding()); err == nil {
			err = c.stream(outbound, c.flag("tls"))
		}
	case "vless":
		err = c.vless(outbound)
	case "trojan":
		outbound["type"], outbound["password"] = "trojan", c.str("password")
		if c.sub("ss-opts").flag("enabled") {
			return nil, unsupported("Trojan with Shadowsocks")
		}
		err = c.stream(outbound, true)
	case "hysteria":
		err = c.hysteria(outbound)
	case "hysteria2":
		err = c.hysteria2(outbound)
	case "tuic":
		err = c.tuic(outbound)
	case "anytls":
		outbound["type"], outbound["password"] = "anytls", c.str("password")
		for key, field := range map[string]string{
			"idle-session-check-interval": "idle_session_check_interval",
			"idle-session-timeout":        "idle_session_timeout",
		} {
			if seconds := toInt(c.fields[key]); seconds > 0 {
				outbound[field] = strconv.Itoa(seconds) + "s"
			}
		}
		if sessions := toInt(c.fields["min-idle-session"]); sessions > 0 {
			outbound["min_idle_session"] = sessions
		}
		err = c.stream(outbound, true)
	case "snell":
		err = c.snell(outbound)
	case "ssh":
		err = c.ssh(outbound)
	default:
		err = unsupported("proxy type")
	}
	if err != nil {
		return nil, err
	}
	switch kind {
	case "ss", "socks5", "vmess", "vless", "trojan", "hysteria", "hysteria2", "tuic", "snell":
		if udp, found := c.fields["udp"]; found && !toBool(udp) {
			outbound["network"] = "tcp"
		}
	}
	return outbound, c.multiplex(outbound)
}

func (c clash) login(outbound object) {
	if username := c.str("username"); username != "" {
		outbound["username"] = username
		if password := c.str("password"); password != "" {
			outbound["password"] = password
		}
	}
}

func (c clash) packetEncoding() string {
	if c.flag("packet-addr") {
		return "packetaddr"
	}
	if c.flag("xudp") {
		return "xudp"
	}
	return c.str("packet-encoding")
}

func (c clash) tls(enabled bool) tlsParams {
	reality := c.sub("reality-opts")
	params := tlsParams{
		enabled:     enabled,
		serverName:  c.str("servername", "sni"),
		insecure:    c.flag("skip-cert-verify"),
		disableSNI:  c.flag("disable-sni"),
		alpn:        c.list("alpn"),
		fingerprint: c.str("client-fingerprint"),
		reality:     enabled && reality.str("public-key") != "",
		publicKey:   reality.str("public-key"),
		shortID:     reality.str("short-id"),
	}
	if ech := c.sub("ech-opts"); ech.flag("enable") {
		// Without an inline configuration the client looks it up by DNS.
		params.ech = ech.str("config")
		if params.ech == "" {
			params.ech = "?"
		}
	}
	return params
}

func (c clash) stream(outbound object, tls bool) error {
	transport := transportParams{network: c.str("network")}
	switch transport.network {
	case "ws":
		options := c.sub("ws-opts")
		transport.path = options.str("path")
		transport.headers = options.sub("headers").fields
		if transport.path == "" {
			transport.path = c.str("ws-path")
		}
		if transport.headers == nil {
			transport.headers = c.sub("ws-headers").fields
		}
		transport.takeHost()
		transport.earlyData = toInt(options.fields["max-early-data"])
		transport.earlyHeader = options.str("early-data-header-name")
		if options.flag("v2ray-http-upgrade") {
			transport.network = "httpupgrade"
		}
	case "h2":
		options := c.sub("h2-opts")
		transport.host = strings.Join(options.list("host"), ",")
		transport.path = options.str("path")
	case "http":
		options := c.sub("http-opts")
		transport.method = options.str("method")
		if paths := options.list("path"); len(paths) > 0 {
			transport.path = paths[0]
		}
		transport.headers = options.sub("headers").fields
		transport.takeHost()
	case "grpc":
		transport.serviceName = c.sub("grpc-opts").str("grpc-service-name")
	}
	return applyStream(outbound, c.tls(tls), transport)
}

// takeHost moves a Host header into the host parameter.
func (p *transportParams) takeHost() {
	p.headers = cloneObject(p.headers)
	for key, value := range p.headers {
		if !strings.EqualFold(key, "host") {
			continue
		}
		if values, ok := value.([]any); ok {
			var hosts []string
			for _, item := range values {
				hosts = append(hosts, toString(item))
			}
			p.host = strings.Join(hosts, ",")
		} else {
			p.host = toString(value)
		}
		delete(p.headers, key)
	}
}

func (c clash) quic(outbound object, defaultALPN string) error {
	tls := c.tls(true)
	tls.quic = true
	if len(tls.alpn) == 0 {
		tls.alpn = []string{defaultALPN}
	}
	encoded, err := tls.object()
	if err != nil {
		return err
	}
	outbound["tls"] = encoded
	return nil
}

func (c clash) shadowsocks(outbound object) error {
	outbound["type"] = "shadowsocks"
	outbound["method"], outbound["password"] = strings.ToLower(c.str("cipher")), c.str("password")
	if c.flag("udp-over-tcp") {
		// Mihomo defaults to the original version of the protocol.
		outbound["udp_over_tcp"] = object{"enabled": true, "version": max(toInt(c.fields["udp-over-tcp-version"]), 1)}
	}
	options := c.sub("plugin-opts")
	var parts []string
	add := func(key, value string) {
		if value != "" {
			parts = append(parts, key+"="+strings.NewReplacer(`\`, `\\`, ";", `\;`, "=", `\=`).Replace(value))
		}
	}
	switch c.str("plugin") {
	case "obfs":
		add("obfs", options.str("mode"))
		add("obfs-host", options.str("host"))
	case "v2ray-plugin":
		if options.flag("skip-cert-verify") || len(options.sub("headers").fields) > 0 || options.flag("v2ray-http-upgrade") {
			return unsupported("v2ray-plugin option")
		}
		add("mode", options.str("mode"))
		if options.flag("tls") {
			parts = append(parts, "tls")
		}
		add("host", options.str("host"))
		add("path", options.str("path"))
		if mux, found := options.fields["mux"]; found && !toBool(mux) {
			parts = append(parts, "mux=0")
		}
	}
	return shadowsocksPlugin(outbound, c.str("plugin"), strings.Join(parts, ";"))
}

func (c clash) vless(outbound object) error {
	outbound["type"], outbound["uuid"] = "vless", c.str("uuid")
	if encryption := c.str("encryption"); encryption != "" && encryption != "none" {
		return unsupported("VLESS encryption")
	}
	flow, err := vlessFlow(c.str("flow"))
	if err != nil {
		return err
	}
	if flow != "" {
		outbound["flow"] = flow
	}
	if err := packetEncoding(outbound, c.packetEncoding()); err != nil {
		return err
	}
	return c.stream(outbound, c.flag("tls"))
}

func (c clash) hysteria(outbound object) error {
	outbound["type"] = "hysteria"
	if protocol := c.str("protocol"); protocol != "" && protocol != "udp" {
		return unsupported("Hysteria transport protocol")
	}
	if auth := c.str("auth-str", "auth_str"); auth != "" {
		outbound["auth_str"] = auth
	} else if auth := c.str("auth"); auth != "" {
		outbound["auth"] = auth
	}
	if obfs := c.str("obfs"); obfs != "" {
		outbound["obfs"] = obfs
	}
	if err := bandwidth(outbound, c.fields["up"], c.fields["down"]); err != nil {
		return err
	}
	return c.quic(outbound, "hysteria")
}

func (c clash) hysteria2(outbound object) error {
	outbound["type"], outbound["password"] = "hysteria2", c.str("password", "auth")
	switch obfs := c.str("obfs"); obfs {
	case "", "none":
	case "salamander":
		outbound["obfs"] = object{"type": obfs, "password": c.str("obfs-password")}
	default:
		return unsupported("Hysteria2 obfuscation")
	}
	if err := bandwidth(outbound, c.fields["up"], c.fields["down"]); err != nil {
		return err
	}
	return c.quic(outbound, "h3")
}

func (c clash) tuic(outbound object) error {
	outbound["type"] = "tuic"
	if c.str("token") != "" {
		return unsupported("TUIC v4")
	}
	outbound["uuid"], outbound["password"] = c.str("uuid"), c.str("password")
	if err := tuicOptions(outbound, c.str("congestion-controller"), c.str("udp-relay-mode")); err != nil {
		return err
	}
	if c.flag("reduce-rtt") {
		outbound["zero_rtt_handshake"] = true
	}
	if c.flag("udp-over-stream") {
		delete(outbound, "udp_relay_mode")
		outbound["udp_over_stream"] = true
	}
	if interval := toInt(c.fields["heartbeat-interval"]); interval > 0 {
		outbound["heartbeat"] = strconv.Itoa(interval) + "ms"
	}
	return c.quic(outbound, "h3")
}

func (c clash) snell(outbound object) error {
	version := toInt(c.fields["version"])
	if version != 4 && version != 6 {
		return unsupported("Snell version")
	}
	outbound["type"], outbound["psk"], outbound["version"] = "snell", c.str("psk"), version
	if obfs := c.sub("obfs-opts"); version == 4 && obfs.str("mode") != "" {
		outbound["obfs_mode"] = obfs.str("mode")
		if host := obfs.str("host"); host != "" {
			outbound["obfs_host"] = host
		}
	}
	return nil
}

func (c clash) ssh(outbound object) error {
	outbound["type"], outbound["user"] = "ssh", c.str("username")
	if password := c.str("password"); password != "" {
		outbound["password"] = password
	}
	if key := c.str("private-key"); key != "" {
		if !strings.Contains(key, "PRIVATE KEY") {
			return unsupported("local file path")
		}
		outbound["private_key"] = strings.Split(strings.TrimSpace(key), "\n")
	}
	if passphrase := c.str("private-key-passphrase"); passphrase != "" {
		outbound["private_key_passphrase"] = passphrase
	}
	if keys := c.list("host-key"); len(keys) > 0 {
		outbound["host_key"] = keys
	}
	if algorithms := c.list("host-key-algorithms"); len(algorithms) > 0 {
		outbound["host_key_algorithms"] = algorithms
	}
	return nil
}

func (c clash) multiplex(outbound object) error {
	smux := c.sub("smux")
	if !smux.flag("enabled") {
		return nil
	}
	switch outbound["type"] {
	case "shadowsocks", "vmess", "vless", "trojan":
	default:
		return unsupported("multiplexing for this protocol")
	}
	multiplex := object{"enabled": true}
	if protocol := smux.str("protocol"); protocol != "" {
		multiplex["protocol"] = protocol
	}
	for key, field := range map[string]string{
		"max-connections": "max_connections", "min-streams": "min_streams", "max-streams": "max_streams",
	} {
		if value := toInt(smux.fields[key]); value > 0 {
			multiplex[field] = value
		}
	}
	if smux.flag("padding") {
		multiplex["padding"] = true
	}
	if brutal := smux.sub("brutal-opts"); brutal.flag("enabled") {
		options := object{"enabled": true}
		if err := bandwidth(options, brutal.fields["up"], brutal.fields["down"]); err != nil {
			return err
		}
		multiplex["brutal"] = options
	}
	outbound["multiplex"] = multiplex
	return nil
}
