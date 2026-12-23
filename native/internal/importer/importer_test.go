package importer

import (
	"encoding/base64"
	stdjson "encoding/json"
	"reflect"
	"strings"
	"testing"
)

const uuid = "5f6b6b0e-3a0e-4f0c-9c57-0d1f0d7a1b2c"

func parse(t *testing.T, content string) *Result {
	t.Helper()
	result, err := Parse([]byte(content))
	if err != nil {
		t.Fatalf("parse %q: %v", content, err)
	}
	return result
}

// single parses one node and returns it with its outbound decoded.
func single(t *testing.T, content string) (Proxy, map[string]any) {
	t.Helper()
	result := parse(t, content)
	if len(result.Proxies) != 1 {
		t.Fatalf("%q: %d proxies, skipped %+v", content, len(result.Proxies), result.Skipped)
	}
	var outbound map[string]any
	if err := stdjson.Unmarshal(result.Proxies[0].Outbound, &outbound); err != nil {
		t.Fatal(err)
	}
	return result.Proxies[0], outbound
}

// expect checks that want is contained in got.
func expect(t *testing.T, label string, got map[string]any, want string) {
	t.Helper()
	var wanted map[string]any
	if err := stdjson.Unmarshal([]byte(want), &wanted); err != nil {
		t.Fatal(err)
	}
	for key, value := range wanted {
		if !reflect.DeepEqual(got[key], value) {
			t.Errorf("%s: %s = %v, want %v", label, key, got[key], value)
		}
	}
}

func encode(text string) string { return base64.StdEncoding.EncodeToString([]byte(text)) }

func TestShareLinks(t *testing.T) {
	const reality = "jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0"
	for _, test := range []struct{ link, name, outbound string }{
		{"ss://" + encode("aes-256-gcm:p@ss:word") + "@[2001:db8::1]:8388#%E9%A6%99%E6%B8%AF%2001", "香港 01",
			`{"type":"shadowsocks","server":"2001:db8::1","server_port":8388,"method":"aes-256-gcm","password":"p@ss:word"}`},
		{"ss://" + encode("chacha20-ietf-poly1305:secret@ss.example:443") + "#legacy", "legacy",
			`{"server":"ss.example","server_port":443,"method":"chacha20-ietf-poly1305","password":"secret"}`},
		{"ss://aes-128-gcm:a%2Fb@ss.example:443/?plugin=obfs-local;obfs=http;obfs-host=cdn.example#obfs", "obfs",
			`{"password":"a/b","plugin":"obfs-local","plugin_opts":"obfs=http;obfs-host=cdn.example"}`},
		{"vmess://" + encode(`{"v":"2","ps":"节点","add":"vm.example","port":443,"id":"`+uuid+`","aid":"0","scy":"auto","net":"ws","host":"cdn.example","path":"/ray?ed=2048","tls":"tls","alpn":"h2,http/1.1"}`), "节点",
			`{"uuid":"` + uuid + `","security":"auto","tls":{"enabled":true,"server_name":"cdn.example"},
			  "transport":{"type":"ws","path":"/ray","headers":{"Host":"cdn.example"},"max_early_data":2048,"early_data_header_name":"Sec-WebSocket-Protocol"}}`},
		{"vless://" + uuid + "@vl.example:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.example&fp=safari&pbk=" + reality + "&sid=6ba85179e30d4fc2&type=tcp#r", "r",
			`{"uuid":"` + uuid + `","flow":"xtls-rprx-vision","tls":{"enabled":true,"server_name":"www.example",
			  "utls":{"enabled":true,"fingerprint":"safari"},"reality":{"enabled":true,"public_key":"` + reality + `","short_id":"6ba85179e30d4fc2"}}}`},
		{"vless://" + uuid + "@vl.example:80?type=httpupgrade&host=a.example&path=%2Fup", "vl.example:80",
			`{"tls":null,"transport":{"type":"httpupgrade","host":"a.example","path":"/up"}}`},
		{"trojan://pa%23ss@tr.example?type=grpc&serviceName=svc&sni=s.example#t", "t",
			`{"server_port":443,"password":"pa#ss","tls":{"enabled":true,"server_name":"s.example"},"transport":{"type":"grpc","service_name":"svc"}}`},
		{"hysteria://hy.example:443?protocol=udp&auth=key&peer=s.example&insecure=1&upmbps=20&downmbps=100&obfs=xplus&obfsParam=o#h", "h",
			`{"auth_str":"key","up_mbps":20,"down_mbps":100,"obfs":"o","tls":{"enabled":true,"server_name":"s.example","insecure":true,"alpn":"hysteria"}}`},
		{"hy2://user:pw@hy.example:443,5000-6000/?obfs=salamander&obfs-password=x#h2", "h2",
			`{"type":"hysteria2","server_port":443,"server_ports":["443:443","5000:6000"],"password":"user:pw","obfs":{"type":"salamander","password":"x"}}`},
		{"tuic://" + uuid + ":pw@tu.example:8443?congestion_control=bbr&udp_relay_mode=quic&alpn=h3&allow_insecure=1#tu", "tu",
			`{"uuid":"` + uuid + `","password":"pw","congestion_control":"bbr","udp_relay_mode":"quic"}`},
		{"anytls://pw@an.example:8443?sni=s.example#an", "an",
			`{"type":"anytls","password":"pw","tls":{"enabled":true,"server_name":"s.example"}}`},
		{"socks5h://user:p%3Aw@[::1]:1080", "[::1]:1080",
			`{"type":"socks","server":"::1","version":"5","username":"user","password":"p:w"}`},
		{"socks://" + encode("user:pw") + "@so.example:1080#s", "s", `{"username":"user","password":"pw"}`},
		{"https://user:pw@pr.example#p", "p",
			`{"type":"http","server_port":443,"username":"user","password":"pw","tls":{"enabled":true}}`},
	} {
		proxy, outbound := single(t, test.link)
		if proxy.Name != test.name {
			t.Errorf("%s: name %q", test.link, proxy.Name)
		}
		if _, tagged := outbound["tag"]; tagged {
			t.Errorf("%s: outbound carries a tag", test.link)
		}
		expect(t, test.link, outbound, test.outbound)
	}
}

func TestResolutionModeAndNetworks(t *testing.T) {
	for link, remote := range map[string]bool{
		"socks5://h:1": false, "socks5h://h:1": true, "socks4://h:1": false, "http://h:1": true,
	} {
		if proxy, _ := single(t, link); proxy.RemoteDNS != remote {
			t.Errorf("%s: remote_dns = %v", link, proxy.RemoteDNS)
		}
	}
	if proxy, _ := single(t, "http://h:1"); !reflect.DeepEqual(proxy.Network, []string{"tcp"}) {
		t.Errorf("http networks = %v", proxy.Network)
	}
	if proxy, _ := single(t, "trojan://p@h:1"); len(proxy.Network) != 2 {
		t.Errorf("trojan networks = %v", proxy.Network)
	}
}

func TestSkipsWhatItCannotHonor(t *testing.T) {
	for link, reason := range map[string]string{
		"vless://" + uuid + "@h:1?type=xhttp":                        ReasonUnsupported,
		"vless://" + uuid + "@h:1?type=kcp":                          ReasonUnsupported,
		"vless://" + uuid + "@h:1?encryption=mlkem768x25519plus.x":   ReasonUnsupported,
		"vless://" + uuid + "@h:1?flow=xtls-rprx-direct":             ReasonUnsupported,
		"vless://" + uuid + "@h:1?security=reality":                  ReasonMalformed,
		"vless://" + uuid + "@h:1?security=reality&pbk=short":        ReasonMalformed,
		"vless://not-a-uuid@h":                                       ReasonMalformed,
		"hysteria2://p@h:1?pinSHA256=aa":                             ReasonUnsupported,
		"ss://" + encode("aes-128-gcm:p") + "@h:1?plugin=kcptun":     ReasonUnsupported,
		"ss://" + encode("no-such-cipher:p") + "@h:1":                ReasonMalformed,
		"ss://aes-128-gcm:p@h:1?plugin=v2ray-plugin;tls;cert=/etc/x": ReasonUnsupported,
		"ssr://abc":                     ReasonUnsupported,
		"vmess://%%%":                   ReasonMalformed,
		"trojan://p@h:70000":            ReasonMalformed,
		"trojan://p@ho st:1":            ReasonMalformed,
		"https://example.test/feed?t=1": ReasonMalformed,
	} {
		result := parse(t, link)
		if len(result.Proxies) != 0 || len(result.Skipped) != 1 || result.Skipped[0].Reason != reason {
			t.Errorf("%s: %+v", link, result)
		}
	}
}

func TestSubscriptionBodies(t *testing.T) {
	lines := "\ufeff# comment\r\ntrojan://one@a.example:443#Same\r\ntrojan://two@a.example:443#Same\r\n" +
		"trojan://one@a.example:443#Copy\r\nwireguard://x@y:1\r\n"
	for _, body := range []string{lines, encode(lines), base64.RawURLEncoding.EncodeToString([]byte(lines))} {
		result := parse(t, body)
		if len(result.Proxies) != 2 || result.Proxies[1].Name != "Same" {
			t.Fatalf("proxies = %+v", result.Proxies)
		}
		reasons := []string{result.Skipped[0].Reason, result.Skipped[1].Reason}
		if !reflect.DeepEqual(reasons, []string{ReasonUnsupported, ReasonDuplicate}) {
			t.Fatalf("skipped = %+v", result.Skipped)
		}
	}
	for _, body := range []string{"", "   ", "<html><body>Not found</body></html>", "{}", `{"error":"x"}`, "proxies: [", "\xff\xfe"} {
		if result, err := Parse([]byte(body)); err == nil {
			t.Errorf("%q accepted: %+v", body, result)
		}
	}
}

func TestClash(t *testing.T) {
	result := parse(t, `
port: 7890
common: &common {udp: true, skip-cert-verify: true}
proxies:
  - {name: "HK 01", type: ss, server: ss.example, port: 443, cipher: aes-128-gcm, password: 0123, udp: false}
  - name: obfs
    type: ss
    server: ss.example
    port: "8388"
    cipher: aes-128-gcm
    password: "x"
    plugin: obfs
    plugin-opts: {mode: tls, host: cdn.example}
  - <<: *common
    name: vmess
    type: vmess
    server: vm.example
    port: 443
    uuid: `+uuid+`
    alterId: 0
    cipher: auto
    tls: true
    servername: sni.example
    network: ws
    ws-opts: {path: /ws, headers: {Host: cdn.example}}
  - name: reality
    type: vless
    server: vl.example
    port: 443
    uuid: `+uuid+`
    flow: xtls-rprx-vision
    tls: true
    servername: www.example
    client-fingerprint: chrome
    reality-opts: {public-key: jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0, short-id: 01234567}
  - {name: hy2, type: hysteria2, server: hy.example, ports: 5000-6000, hop-interval: 15-30, password: p, up: 30 Mbps, down: "200"}
  - {name: tuic, type: tuic, server: tu.example, port: 443, uuid: `+uuid+`, password: p, congestion-controller: bbr, heartbeat-interval: 10000}
  - {name: wg, type: wireguard, server: wg.example, port: 1}
  - {name: chained, type: trojan, server: tr.example, port: 1, password: p, dialer-proxy: hy2}
  - {name: DIRECT, type: direct}
proxy-groups:
  - {name: auto, type: url-test, proxies: [hy2]}
`)
	if len(result.Proxies) != 6 || len(result.Skipped) != 2 {
		t.Fatalf("%d proxies, skipped %+v", len(result.Proxies), result.Skipped)
	}
	for i, want := range []string{
		`{"type":"shadowsocks","password":"0123","network":"tcp"}`,
		`{"plugin":"obfs-local","plugin_opts":"obfs=tls;obfs-host=cdn.example"}`,
		`{"type":"vmess","tls":{"enabled":true,"server_name":"sni.example","insecure":true},"transport":{"type":"ws","path":"/ws","headers":{"Host":"cdn.example"}}}`,
		`{"type":"vless","tls":{"enabled":true,"server_name":"www.example","utls":{"enabled":true,"fingerprint":"chrome"},"reality":{"enabled":true,"public_key":"jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0","short_id":"01234567"}}}`,
		`{"type":"hysteria2","server_port":5000,"server_ports":"5000:6000","hop_interval":"15s","up_mbps":30,"down_mbps":200}`,
		`{"type":"tuic","congestion_control":"bbr","heartbeat":"10s"}`,
	} {
		var outbound map[string]any
		if err := stdjson.Unmarshal(result.Proxies[i].Outbound, &outbound); err != nil {
			t.Fatal(err)
		}
		expect(t, result.Proxies[i].Name, outbound, want)
	}
}

func TestSingBoxJSON(t *testing.T) {
	config := `{"inbounds":[{"type":"tun"}],"route":{"final":"a"},"outbounds":[
	  {"type":"selector","tag":"pick","outbounds":["a"]},{"type":"direct","tag":"direct"},
	  {"type":"trojan","tag":"a","server":"tr.example","server_port":443,"password":"p","bind_interface":"eth0","domain_resolver":"dns","tls":{"enabled":true}},
	  {"type":"trojan","tag":"b","server":"tr.example","server_port":443,"password":"p","tls":{"enabled":true,"certificate_path":"/etc/passwd"}},
	  {"type":"trojan","tag":"c","server":"tr.example","server_port":443,"password":"p","detour":"a"},
	  {"type":"tor","tag":"d","executable_path":"/bin/sh"},
	  {"type":"trojan","tag":"e","server":"tr.example","server_port":443,"password":"p","surprise":1}]}`
	result := parse(t, config)
	if len(result.Proxies) != 1 || len(result.Skipped) != 4 {
		t.Fatalf("%+v", result)
	}
	if text := string(result.Proxies[0].Outbound); strings.Contains(text, "eth0") || strings.Contains(text, "resolver") {
		t.Fatalf("host fields kept: %s", text)
	}
	// A normalized outbound imports to itself.
	again := parse(t, string(result.Proxies[0].Outbound))
	if len(again.Proxies) != 1 || string(again.Proxies[0].Outbound) != string(result.Proxies[0].Outbound) {
		t.Fatalf("not stable: %+v", again)
	}
}

func TestSkippedEntriesHideCredentials(t *testing.T) {
	result := parse(t, "vless://"+uuid+"@h:1?security=reality&pbk=top-secret#bad\nss://"+encode("bad-cipher:top-secret")+"@h:1#bad")
	encoded, err := stdjson.Marshal(result.Skipped)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Skipped) != 2 || strings.Contains(string(encoded), "secret") {
		t.Fatalf("skipped = %s", encoded)
	}
}
