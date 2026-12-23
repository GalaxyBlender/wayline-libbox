package importer

import (
	"bytes"
	stdjson "encoding/json"
	"net/url"
	"strings"
)

// link is a share link split without net/url, which rejects the port lists,
// raw Base64 and unescaped credentials found in real links.
type link struct {
	scheme string
	// body is everything between the scheme and the fragment.
	body     string
	user     string
	hasUser  bool
	host     string
	port     string
	path     string
	query    url.Values
	fragment string
}

func parseLinks(text string) *batch {
	collected := &batch{}
	for _, line := range strings.FieldsFunc(text, func(r rune) bool { return r == '\n' || r == '\r' }) {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") {
			continue
		}
		name, c, err := parseLink(line)
		collected.add(name, c, err)
	}
	return collected
}

func splitLink(line string) (link, error) {
	scheme, rest, found := strings.Cut(line, "://")
	if !found {
		return link{}, malformed("share link")
	}
	l := link{scheme: strings.ToLower(scheme)}
	l.body, l.fragment, _ = strings.Cut(rest, "#")
	l.fragment = decodeFragment(l.fragment)

	main, query, _ := strings.Cut(l.body, "?")
	// Links carry literal plus signs and semicolons, which the form encoding
	// of net/url would turn into spaces and errors.
	query = strings.NewReplacer("&amp;", "&", "+", "%2B", ";", "%3B").Replace(query)
	var err error
	if l.query, err = url.ParseQuery(query); err != nil {
		return l, malformed("link parameters")
	}
	if at := strings.LastIndexByte(main, '@'); at >= 0 {
		l.hasUser = true
		if l.user, err = url.PathUnescape(main[:at]); err != nil {
			return l, malformed("credentials")
		}
		main = main[at+1:]
	}
	authority, path, _ := strings.Cut(main, "/")
	l.path = path
	if strings.HasPrefix(authority, "[") {
		host, tail, closed := strings.Cut(authority[1:], "]")
		if !closed {
			return l, malformed("server")
		}
		l.host, l.port = host, strings.TrimPrefix(tail, ":")
	} else {
		l.host, l.port, _ = strings.Cut(authority, ":")
	}
	l.host = strings.ToLower(strings.TrimSuffix(l.host, "."))
	return l, nil
}

// get returns the first non-empty parameter among keys.
func (l link) get(keys ...string) string {
	for _, key := range keys {
		if value := l.query.Get(key); value != "" {
			return value
		}
	}
	return ""
}

func (l link) flag(keys ...string) bool { return toBool(l.get(keys...)) }

func (l link) outbound(kind, defaultPort string) (object, error) {
	port := l.port
	if port == "" {
		port = defaultPort
	}
	number, err := toPort(port)
	if err != nil {
		return nil, err
	}
	return object{"type": kind, "server": l.host, "server_port": number}, nil
}

// tls reads the parameters common to Xray-style links.
func (l link) tls(enabled bool) (tlsParams, error) {
	switch {
	case l.get("pqv") != "":
		return tlsParams{}, unsupported("REALITY ML-DSA verification")
	case l.get("pcs", "pinSHA256") != "":
		return tlsParams{}, unsupported("certificate pinning")
	}
	return tlsParams{
		enabled:     enabled,
		serverName:  l.get("sni", "peer", "servername"),
		insecure:    l.flag("allowInsecure", "allow_insecure", "insecure", "skip-cert-verify"),
		disableSNI:  l.flag("disable_sni"),
		alpn:        splitList(l.get("alpn")),
		fingerprint: l.get("fp"),
		publicKey:   l.get("pbk"),
		shortID:     l.get("sid"),
		ech:         l.get("ech"),
	}, nil
}

func (l link) transport() transportParams {
	return transportParams{
		network:     l.get("type"),
		headerType:  l.get("headerType"),
		host:        l.get("host"),
		path:        l.get("path"),
		serviceName: l.get("serviceName", "servicename"),
	}
}

// stream applies `security`, TLS and `type` parameters.
func (l link) stream(outbound object, defaultSecurity string) error {
	security := l.get("security")
	if security == "" {
		security = defaultSecurity
	}
	tls, err := l.tls(security != "none")
	if err != nil {
		return err
	}
	switch security {
	case "none", "tls":
	case "reality":
		tls.reality = true
	default:
		return unsupported("transport security")
	}
	return applyStream(outbound, tls, l.transport())
}

func parseLink(line string) (string, candidate, error) {
	l, err := splitLink(line)
	if err != nil {
		return l.fragment, candidate{}, err
	}
	name := l.fragment
	c := candidate{}
	switch l.scheme {
	case "ss":
		c.outbound, err = l.shadowsocks()
	case "vmess":
		c.outbound, name, err = l.vmess()
	case "vless":
		c.outbound, err = l.vless()
	case "trojan":
		c.outbound, err = l.trojan()
	case "hysteria":
		c.outbound, err = l.hysteria()
	case "hysteria2", "hy2":
		c.outbound, err = l.hysteria2()
	case "tuic":
		c.outbound, err = l.tuic()
	case "anytls":
		c.outbound, err = l.anytls()
	case "socks", "socks5", "socks5h", "socks4", "socks4a":
		c.localDNS = l.scheme == "socks5" || l.scheme == "socks4"
		c.outbound, err = l.socks()
	case "http", "https":
		c.outbound, err = l.http()
	default:
		err = unsupported("link scheme")
	}
	return name, c, err
}

func (l link) shadowsocks() (object, error) {
	user := l.user
	if !l.hasUser {
		// Legacy form: everything before the fragment is one Base64 text.
		encoded, _, _ := strings.Cut(l.body, "?")
		decoded, ok := decodeBase64(strings.TrimSuffix(encoded, "/"))
		if !ok {
			return nil, malformed("Shadowsocks link")
		}
		text := string(decoded)
		at := strings.LastIndexByte(text, '@')
		if at < 0 {
			return nil, malformed("Shadowsocks link")
		}
		inner, err := splitLink("ss://" + text[at+1:])
		if err != nil {
			return nil, err
		}
		user, l.host, l.port = text[:at], inner.host, inner.port
	} else if !strings.Contains(user, ":") {
		decoded, ok := decodeBase64(user)
		if !ok {
			return nil, malformed("Shadowsocks credentials")
		}
		user = string(decoded)
	}
	method, password, found := strings.Cut(user, ":")
	if !found {
		return nil, malformed("Shadowsocks credentials")
	}
	if network := l.get("type"); network != "" && network != "tcp" {
		return nil, unsupported("Shadowsocks transport")
	}
	outbound, err := l.outbound("shadowsocks", "")
	if err != nil {
		return nil, err
	}
	outbound["method"] = strings.ToLower(method)
	outbound["password"] = password
	if l.flag("uot", "udp-over-tcp") {
		outbound["udp_over_tcp"] = true
	}
	plugin, options, _ := strings.Cut(l.get("plugin"), ";")
	return outbound, shadowsocksPlugin(outbound, plugin, options)
}

func (l link) vmess() (object, string, error) {
	if l.hasUser {
		outbound, err := l.outbound("vmess", "")
		if err != nil {
			return nil, l.fragment, err
		}
		outbound["uuid"] = l.user
		outbound["security"] = "auto"
		if method := l.get("encryption"); method != "" {
			outbound["security"] = method
		}
		if err := packetEncoding(outbound, l.get("packetEncoding")); err != nil {
			return nil, l.fragment, err
		}
		return outbound, l.fragment, l.stream(outbound, "none")
	}
	decoded, ok := decodeBase64(l.body)
	if !ok {
		return nil, l.fragment, malformed("VMess link")
	}
	decoder := stdjson.NewDecoder(bytes.NewReader(decoded))
	decoder.UseNumber()
	var fields object
	if decoder.Decode(&fields) != nil {
		return nil, l.fragment, malformed("VMess link")
	}
	get := func(key string) string { return strings.TrimSpace(toString(fields[key])) }
	name := get("ps")
	if name == "" {
		name = l.fragment
	}
	outbound := object{
		"type":        "vmess",
		"server":      strings.Trim(get("add"), "[]"),
		"server_port": get("port"),
		"uuid":        get("id"),
		"security":    "auto",
	}
	port, err := toPort(fields["port"])
	if err != nil {
		return nil, name, err
	}
	outbound["server_port"] = port
	if method := get("scy"); method != "" {
		outbound["security"] = method
	}
	if aid := toInt(fields["aid"]); aid > 0 {
		outbound["alter_id"] = aid
	}
	tls := tlsParams{
		serverName:  get("sni"),
		insecure:    toBool(fields["insecure"]) || toBool(fields["allowInsecure"]),
		alpn:        splitList(get("alpn")),
		fingerprint: get("fp"),
	}
	switch get("tls") {
	case "", "none":
	case "tls":
		tls.enabled = true
	case "reality":
		tls.enabled, tls.reality = true, true
		tls.publicKey, tls.shortID = get("pbk"), get("sid")
	default:
		return nil, name, unsupported("transport security")
	}
	transport := transportParams{
		network:    get("net"),
		headerType: get("type"),
		host:       get("host"),
		path:       get("path"),
	}
	if transport.network == "grpc" {
		// The format reuses path for the service name, type for the gRPC
		// mode and host for the authority.
		transport.serviceName = transport.path
	}
	return outbound, name, applyStream(outbound, tls, transport)
}

func (l link) vless() (object, error) {
	if encryption := l.get("encryption"); encryption != "" && encryption != "none" {
		return nil, unsupported("VLESS encryption")
	}
	outbound, err := l.outbound("vless", "")
	if err != nil {
		return nil, err
	}
	outbound["uuid"] = l.user
	flow, err := vlessFlow(l.get("flow"))
	if err != nil {
		return nil, err
	}
	if flow != "" {
		outbound["flow"] = flow
	}
	if err := packetEncoding(outbound, l.get("packetEncoding")); err != nil {
		return nil, err
	}
	return outbound, l.stream(outbound, "none")
}

func (l link) trojan() (object, error) {
	outbound, err := l.outbound("trojan", "443")
	if err != nil {
		return nil, err
	}
	if l.user == "" {
		return nil, malformed("password")
	}
	outbound["password"] = l.user
	if flow := l.get("flow"); flow != "" {
		return nil, unsupported("Trojan flow")
	}
	return outbound, l.stream(outbound, "tls")
}

// quic fills the TLS object of protocols that always run over QUIC.
func (l link) quic(outbound object, defaultALPN ...string) error {
	tls, err := l.tls(true)
	if err != nil {
		return err
	}
	tls.quic = true
	if len(tls.alpn) == 0 {
		tls.alpn = defaultALPN
	}
	encoded, err := tls.object()
	if err != nil {
		return err
	}
	outbound["tls"] = encoded
	return nil
}

// hopping applies a port list from the authority or the `mport` parameter.
func (l *link) hopping() ([]string, error) {
	ports := l.get("mport", "ports")
	if strings.ContainsAny(l.port, ",-") {
		ports = l.port
	}
	if ports == "" {
		return nil, nil
	}
	ranges, first, err := portRanges(ports)
	if err != nil {
		return nil, err
	}
	if _, err := toPort(l.port); err != nil {
		l.port = toString(first)
	}
	return ranges, nil
}

func (l link) hysteria() (object, error) {
	if protocol := l.get("protocol"); protocol != "" && protocol != "udp" {
		return nil, unsupported("Hysteria transport protocol")
	}
	ports, err := l.hopping()
	if err != nil {
		return nil, err
	}
	outbound, err := l.outbound("hysteria", "443")
	if err != nil {
		return nil, err
	}
	if ports != nil {
		outbound["server_ports"] = ports
	}
	if auth := l.get("auth", "auth_str"); auth != "" {
		outbound["auth_str"] = auth
	}
	if obfs := l.get("obfs"); obfs != "" && obfs != "xplus" && obfs != "none" {
		return nil, unsupported("Hysteria obfuscation")
	}
	if password := l.get("obfsParam", "obfs-password"); password != "" {
		outbound["obfs"] = password
	}
	if err := bandwidth(outbound, l.get("upmbps", "up"), l.get("downmbps", "down")); err != nil {
		return nil, err
	}
	return outbound, l.quic(outbound, "hysteria")
}

func bandwidth(outbound object, up, down any) error {
	for key, value := range map[string]any{"up_mbps": up, "down_mbps": down} {
		speed, err := megabits(value)
		if err != nil {
			return err
		}
		if speed > 0 {
			outbound[key] = speed
		}
	}
	return nil
}

func (l link) hysteria2() (object, error) {
	ports, err := l.hopping()
	if err != nil {
		return nil, err
	}
	outbound, err := l.outbound("hysteria2", "443")
	if err != nil {
		return nil, err
	}
	if ports != nil {
		outbound["server_ports"] = ports
	}
	password := l.user
	if password == "" {
		password = l.get("auth")
	}
	outbound["password"] = password
	switch obfs := l.get("obfs"); obfs {
	case "", "none":
	case "salamander":
		outbound["obfs"] = object{"type": obfs, "password": l.get("obfs-password", "obfsPassword")}
	default:
		return nil, unsupported("Hysteria2 obfuscation")
	}
	if err := bandwidth(outbound, l.get("upmbps", "up"), l.get("downmbps", "down")); err != nil {
		return nil, err
	}
	return outbound, l.quic(outbound, "h3")
}

func (l link) tuic() (object, error) {
	outbound, err := l.outbound("tuic", "443")
	if err != nil {
		return nil, err
	}
	uuid, password, found := strings.Cut(l.user, ":")
	if !found {
		password = l.get("password")
	}
	outbound["uuid"], outbound["password"] = uuid, password
	if err := tuicOptions(outbound, l.get("congestion_control", "congestion_controller"), l.get("udp_relay_mode")); err != nil {
		return nil, err
	}
	if l.flag("reduce_rtt", "zero_rtt_handshake") {
		outbound["zero_rtt_handshake"] = true
	}
	return outbound, l.quic(outbound, "h3")
}

func tuicOptions(outbound object, congestion, relay string) error {
	switch congestion {
	case "":
	case "cubic", "new_reno", "bbr":
		outbound["congestion_control"] = congestion
	default:
		return unsupported("TUIC congestion control")
	}
	switch relay {
	case "":
	case "native", "quic":
		outbound["udp_relay_mode"] = relay
	default:
		return unsupported("TUIC UDP relay mode")
	}
	return nil
}

func (l link) anytls() (object, error) {
	outbound, err := l.outbound("anytls", "443")
	if err != nil {
		return nil, err
	}
	outbound["password"] = l.user
	if network := l.get("type"); network != "" && network != "tcp" {
		return nil, unsupported("AnyTLS transport")
	}
	return outbound, l.stream(outbound, "tls")
}

func (l link) socks() (object, error) {
	outbound, err := l.outbound("socks", "1080")
	if err != nil {
		return nil, err
	}
	if l.path != "" || len(l.query) > 0 {
		return nil, malformed("SOCKS address")
	}
	switch l.scheme {
	case "socks4":
		outbound["version"] = "4"
	case "socks4a":
		outbound["version"] = "4a"
	default:
		outbound["version"] = "5"
	}
	return outbound, l.userPassword(outbound, l.scheme == "socks")
}

func (l link) http() (object, error) {
	defaultPort := "80"
	if l.scheme == "https" {
		defaultPort = "443"
	}
	outbound, err := l.outbound("http", defaultPort)
	if err != nil {
		return nil, err
	}
	if l.path != "" {
		// A web address, not a proxy server.
		return nil, malformed("HTTP proxy address")
	}
	if l.scheme == "https" {
		tls, err := l.tls(true)
		if err != nil {
			return nil, err
		}
		if outbound["tls"], err = tls.object(); err != nil {
			return nil, err
		}
	} else if len(l.query) > 0 {
		return nil, malformed("HTTP proxy address")
	}
	return outbound, l.userPassword(outbound, false)
}

// userPassword splits the credentials. The colon separating them is the first
// one, so it is looked up before percent-decoding would reveal others.
func (l link) userPassword(outbound object, mayBeEncoded bool) error {
	if !l.hasUser {
		return nil
	}
	main, _, _ := strings.Cut(l.body, "?")
	raw := main[:strings.LastIndexByte(main, '@')]
	username, password, found := strings.Cut(raw, ":")
	var err error
	if username, err = url.PathUnescape(username); err != nil {
		return malformed("credentials")
	}
	if password, err = url.PathUnescape(password); err != nil {
		return malformed("credentials")
	}
	if !found && mayBeEncoded {
		if decoded, ok := decodeBase64(username); ok {
			if user, secret, split := strings.Cut(string(decoded), ":"); split {
				username, password = user, secret
			}
		}
	}
	if username == "" {
		if password != "" {
			return malformed("credentials")
		}
		return nil
	}
	outbound["username"] = username
	if password != "" {
		outbound["password"] = password
	}
	return nil
}
