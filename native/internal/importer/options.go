package importer

import (
	"encoding/base64"
	stdjson "encoding/json"
	"encoding/pem"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

// tlsParams is the TLS client configuration shared by the source formats.
type tlsParams struct {
	enabled     bool
	serverName  string
	insecure    bool
	disableSNI  bool
	alpn        []string
	fingerprint string
	reality     bool
	publicKey   string
	shortID     string
	ech         string
	// quic marks protocols whose TLS runs inside QUIC, where uTLS and Reality
	// do not apply.
	quic bool
}

func (p tlsParams) object() (object, error) {
	if !p.enabled {
		return nil, nil
	}
	tls := object{"enabled": true}
	if p.serverName != "" {
		tls["server_name"] = p.serverName
	}
	if p.insecure {
		tls["insecure"] = true
	}
	if p.disableSNI {
		tls["disable_sni"] = true
	}
	if len(p.alpn) > 0 {
		tls["alpn"] = p.alpn
	}
	if p.ech != "" {
		config, ok := decodeBase64(p.ech)
		if !ok {
			return nil, unsupported("ECH configuration source")
		}
		block := pem.EncodeToMemory(&pem.Block{Type: "ECH CONFIGS", Bytes: config})
		tls["ech"] = object{"enabled": true, "config": strings.Split(strings.TrimSpace(string(block)), "\n")}
	}
	if p.reality {
		if p.quic {
			return nil, unsupported("REALITY over QUIC")
		}
		if p.publicKey == "" {
			return nil, malformed("REALITY public key")
		}
		reality := object{"enabled": true, "public_key": p.publicKey}
		if p.shortID != "" {
			reality["short_id"] = p.shortID
		}
		tls["reality"] = reality
	}
	if !p.quic && (p.fingerprint != "" && p.fingerprint != "none" || p.reality) {
		tls["utls"] = object{"enabled": true, "fingerprint": fingerprint(p.fingerprint)}
	}
	return tls, nil
}

// fingerprint maps a uTLS name to one sing-box knows. The value only shapes
// the ClientHello, so an unknown browser falls back to Chrome.
func fingerprint(name string) string {
	name = strings.ToLower(name)
	switch name {
	case "firefox", "edge", "safari", "360", "qq", "ios", "android", "random", "randomized":
		return name
	default:
		return "chrome"
	}
}

// transportParams is a V2Ray stream transport as share links describe it.
type transportParams struct {
	network     string
	headerType  string
	host        string
	path        string
	serviceName string
	headers     object
	method      string
	earlyData   int
	earlyHeader string
}

func (p transportParams) object() (object, error) {
	hosts := splitList(p.host)
	switch strings.ToLower(p.network) {
	case "", "tcp", "raw":
		switch p.headerType {
		case "", "none":
			return nil, nil
		case "http":
			return p.http(hosts), nil
		}
		return nil, unsupported("TCP header type")
	case "http", "h2":
		return p.http(hosts), nil
	case "ws", "websocket":
		transport := object{"type": "ws"}
		path, earlyData := splitEarlyData(p.path)
		header := p.earlyHeader
		if p.earlyData > 0 {
			earlyData = p.earlyData
		}
		if path != "" {
			transport["path"] = path
		}
		if earlyData > 0 {
			if header == "" {
				header = "Sec-WebSocket-Protocol"
			}
			transport["max_early_data"] = earlyData
			transport["early_data_header_name"] = header
		}
		headers := cloneObject(p.headers)
		if p.host != "" {
			headers["Host"] = p.host
		}
		if len(headers) > 0 {
			transport["headers"] = headers
		}
		return transport, nil
	case "httpupgrade":
		transport := object{"type": "httpupgrade"}
		if path, _ := splitEarlyData(p.path); path != "" {
			transport["path"] = path
		}
		if p.host != "" {
			transport["host"] = p.host
		}
		if len(p.headers) > 0 {
			transport["headers"] = p.headers
		}
		return transport, nil
	case "grpc", "gun":
		if strings.HasPrefix(p.serviceName, "/") {
			return nil, unsupported("custom gRPC path")
		}
		transport := object{"type": "grpc"}
		if p.serviceName != "" {
			transport["service_name"] = p.serviceName
		}
		return transport, nil
	case "quic":
		if p.headerType != "" && p.headerType != "none" || p.host != "" && p.host != "none" {
			return nil, unsupported("QUIC header or encryption")
		}
		return object{"type": "quic"}, nil
	case "xhttp", "splithttp":
		return nil, unsupported("XHTTP transport")
	case "kcp", "mkcp":
		return nil, unsupported("mKCP transport")
	default:
		return nil, unsupported("transport")
	}
}

func (p transportParams) http(hosts []string) object {
	transport := object{"type": "http"}
	if len(hosts) > 0 {
		transport["host"] = hosts
	}
	if p.path != "" {
		transport["path"] = p.path
	}
	if p.method != "" {
		transport["method"] = p.method
	}
	if len(p.headers) > 0 {
		transport["headers"] = p.headers
	}
	return transport
}

// applyStream adds the transport and TLS objects to outbound.
func applyStream(outbound object, tls tlsParams, transport transportParams) error {
	stream, err := transport.object()
	if err != nil {
		return err
	}
	if stream != nil {
		outbound["transport"] = stream
		switch stream["type"] {
		case "ws", "httpupgrade":
			// WebSocket upgrades exist only in HTTP/1.1. A link offering h2
			// would let the server negotiate a protocol that cannot carry them.
			tls.alpn = nil
		case "quic":
			tls.quic = true
		}
	}
	if tls.serverName == "" && transport.host != "" {
		// Clients of these links use the camouflage host as the SNI.
		if hosts := splitList(transport.host); len(hosts) > 0 && validHost(hosts[0]) && !isIP(hosts[0]) {
			tls.serverName = hosts[0]
		}
	}
	encoded, err := tls.object()
	if err != nil {
		return err
	}
	if encoded != nil {
		outbound["tls"] = encoded
	}
	return nil
}

// splitEarlyData extracts Xray's `?ed=` early data size from a path.
func splitEarlyData(path string) (string, int) {
	base, query, found := strings.Cut(path, "?")
	if !found {
		return path, 0
	}
	values, err := url.ParseQuery(query)
	if err != nil || !values.Has("ed") {
		return path, 0
	}
	size, err := strconv.Atoi(values.Get("ed"))
	if err != nil || size < 0 {
		return path, 0
	}
	values.Del("ed")
	if rest := values.Encode(); rest != "" {
		base += "?" + rest
	}
	return base, size
}

func vlessFlow(flow string) (string, error) {
	switch strings.TrimSuffix(flow, "-udp443") {
	case "", "none":
		return "", nil
	case "xtls-rprx-vision":
		return "xtls-rprx-vision", nil
	}
	return "", unsupported("VLESS flow")
}

func packetEncoding(outbound object, value string) error {
	switch strings.ToLower(value) {
	case "":
	case "none":
		outbound["packet_encoding"] = ""
	case "xudp", "packet":
		outbound["packet_encoding"] = "xudp"
	case "packetaddr", "packet-addr":
		outbound["packet_encoding"] = "packetaddr"
	default:
		return unsupported("packet encoding")
	}
	return nil
}

// shadowsocksPlugin maps a SIP003 plugin to one built into sing-box.
func shadowsocksPlugin(outbound object, name, options string) error {
	switch name {
	case "", "none":
		return nil
	case "obfs-local", "simple-obfs", "obfs":
		name = "obfs-local"
	case "v2ray-plugin":
		for _, item := range strings.Split(options, ";") {
			// sing-box would read this certificate from a local file.
			if key, _, _ := strings.Cut(item, "="); strings.TrimSpace(key) == "cert" {
				return unsupported("local file path")
			}
		}
	default:
		return unsupported("Shadowsocks plugin")
	}
	outbound["plugin"] = name
	if options != "" {
		outbound["plugin_opts"] = options
	}
	return nil
}

// portRanges converts port hopping lists such as "443,5000-6000" to
// sing-box's "443:443", "5000:6000", and returns the first port.
func portRanges(value string) ([]string, uint16, error) {
	var ranges []string
	var first uint16
	for _, item := range splitList(strings.ReplaceAll(value, "/", ",")) {
		from, to, found := strings.Cut(item, "-")
		if !found {
			from, to, found = strings.Cut(item, ":")
		}
		if !found {
			to = from
		}
		start, err := toPort(from)
		if err != nil {
			return nil, 0, malformed("port range")
		}
		end, err := toPort(to)
		if err != nil || end < start {
			return nil, 0, malformed("port range")
		}
		if first == 0 {
			first = start
		}
		ranges = append(ranges, strconv.Itoa(int(start))+":"+strconv.Itoa(int(end)))
	}
	if first == 0 {
		return nil, 0, malformed("port range")
	}
	return ranges, first, nil
}

// megabits reads a bandwidth such as 100, "100" or "100 Mbps".
func megabits(value any) (int, error) {
	text := strings.ToLower(strings.TrimSpace(toString(value)))
	if text == "" {
		return 0, nil
	}
	digits := strings.TrimRight(text, "abcdefghijklmnopqrstuvwxyz/ ")
	unit := strings.TrimSpace(text[len(digits):])
	amount, err := strconv.ParseFloat(strings.TrimSpace(digits), 64)
	if err != nil || amount < 0 || amount > 1e9 {
		return 0, malformed("bandwidth")
	}
	switch unit {
	case "", "m", "mbps", "mb/s", "mbit/s":
	case "g", "gbps":
		amount *= 1000
	case "k", "kbps":
		amount /= 1000
	default:
		return 0, unsupported("bandwidth unit")
	}
	return max(int(amount), 1), nil
}

func toPort(value any) (uint16, error) {
	port, err := strconv.ParseUint(strings.TrimSpace(toString(value)), 10, 16)
	if err != nil || port == 0 {
		return 0, malformed("port")
	}
	return uint16(port), nil
}

func toInt(value any) int {
	number, _ := strconv.Atoi(strings.TrimSpace(toString(value)))
	return number
}

// toString renders the scalar types the JSON and YAML decoders produce.
func toString(value any) string {
	switch value := value.(type) {
	case string:
		return value
	case stdjson.Number:
		return value.String()
	case int:
		return strconv.Itoa(value)
	case int64:
		return strconv.FormatInt(value, 10)
	case uint64:
		return strconv.FormatUint(value, 10)
	case uint16:
		return strconv.FormatUint(uint64(value), 10)
	case float64:
		return strconv.FormatFloat(value, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(value)
	default:
		return ""
	}
}

func toBool(value any) bool {
	switch strings.ToLower(strings.TrimSpace(toString(value))) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

func splitList(value string) []string {
	var items []string
	for _, item := range strings.Split(value, ",") {
		if item = strings.TrimSpace(item); item != "" {
			items = append(items, item)
		}
	}
	return items
}

func cloneObject(value object) object {
	clone := make(object, len(value)+1)
	for key, item := range value {
		clone[key] = item
	}
	return clone
}

func isIP(host string) bool {
	_, err := netip.ParseAddr(host)
	return err == nil
}

// decodeBase64 accepts the standard and URL-safe alphabets, with or without
// padding, and ignores whitespace.
func decodeBase64(text string) ([]byte, bool) {
	text = strings.Map(func(r rune) rune {
		switch r {
		case ' ', '\t', '\r', '\n':
			return -1
		case '-':
			return '+'
		case '_':
			return '/'
		}
		return r
	}, text)
	decoded, err := base64.RawStdEncoding.DecodeString(strings.TrimRight(text, "="))
	return decoded, err == nil && len(decoded) > 0
}
